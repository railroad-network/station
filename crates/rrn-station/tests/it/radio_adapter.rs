//! The station's supervision of the radio adapter, with shell scripts standing in
//! for `rnsd` and the adapter.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

use crate::reticulum_spike::build_bundle;

const RNSD: &str = "#!/bin/sh\n\
    if [ \"$1\" = --version ]; then echo 'rnsd 1.5.2'; exit 0; fi\n\
    exec sleep 3600\n";

/// Opens a station that runs `adapter`, a shell script whose `$2` is the
/// Reticulum config directory.
async fn open_station(dir: &Path, adapter: &str) -> Station {
    const PASSPHRASE: &str = "adapter-passphrase";
    let rnsd = dir.join("rnsd");
    std::fs::write(&rnsd, RNSD).unwrap();
    std::fs::set_permissions(&rnsd, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = dir.join("adapter.sh");
    std::fs::write(&script, adapter).unwrap();
    let data = dir.join("data");
    Station::init(&data, PASSPHRASE).unwrap();
    std::fs::write(
        data.join("config.toml"),
        format!(
            "[network]\nlisten = \"127.0.0.1:0\"\n\n\
             [mobile]\nlisten = \"127.0.0.1:0\"\nadvertise = false\n\n\
             [sidecar]\nenabled = true\nrnsd_path = \"{rnsd}\"\n\n\
             [lora]\nadapter_script = \"{script}\"\nadapter_python = \"/bin/sh\"\n\
             raw_bytes_per_sec = 4000.0\nduty_cycle_percent = 100.0\n",
            rnsd = rnsd.display(),
            script = script.display(),
        ),
    )
    .unwrap();
    Station::open(StationParams {
        data_dir: data,
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap()
}

/// Polls `status` until the adapter block satisfies `done`, and returns it.
async fn wait_for_adapter(
    client: &UnixClient,
    what: &str,
    done: impl Fn(&str, &str) -> bool,
) -> String {
    let start = std::time::Instant::now();
    loop {
        let status = client.call("status", serde_json::json!({})).await.unwrap();
        let adapter = &status["connectivity"]["adapter"];
        let state = adapter["state"].as_str().unwrap_or_default();
        let reason = adapter["reason"].as_str().unwrap_or_default();
        if done(state, reason) {
            return reason.to_string();
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "never saw {what}; last adapter block: {adapter}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_that_cannot_be_heard_is_restarted_and_sends_the_queued_push_again() {
    let dir = tempfile::tempdir().unwrap();
    // The first run waits to be sent something, then puts a log line in the frame
    // stream and stays running. Later runs record what they are sent.
    let station = open_station(
        dir.path(),
        r#"echo run >> "$2/runs"
n=$(wc -l < "$2/runs" | tr -d ' ')
if [ "$n" = 1 ]; then
  head -c 1 > /dev/null
  echo '[Notice] something happened'
  exec cat > /dev/null
fi
exec cat > "$2/sent-$n"
"#,
    )
    .await;
    let client = UnixClient::new(station.socket_path());
    wait_for_adapter(&client, "a running adapter", |s, _| s == "running").await;

    let destination = "22".repeat(16);
    client
        .call(
            "dtn_push",
            serde_json::json!({
                "bundle_hex": hex(&build_bundle(1).encode()),
                "endpoint_hex": destination,
            }),
        )
        .await
        .expect("dtn_push");

    let reason = wait_for_adapter(&client, "a restart", |s, _| s == "restarting").await;
    assert!(reason.contains("not a frame"), "reason: {reason}");

    let second = dir.path().join("data/reticulum/sent-2");
    let start = std::time::Instant::now();
    while !std::fs::read(&second).is_ok_and(|sent| {
        sent.windows(destination.len())
            .any(|w| w == destination.as_bytes())
    }) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the restarted adapter was never sent the queued push"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_for_adapter(&client, "a running adapter", |s, _| s == "running").await;
    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_that_keeps_failing_is_restarted_more_slowly() {
    let dir = tempfile::tempdir().unwrap();
    let station = open_station(dir.path(), "exec 1>&-\nexec cat > /dev/null\n").await;
    let client = UnixClient::new(station.socket_path());
    wait_for_adapter(&client, "a second, longer backoff", |_, reason| {
        reason.contains("attempt 2, next in 4s")
    })
    .await;
    station.shutdown().await;
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
