use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rrn_crypto::keypair::Keypair;
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

use crate::reticulum_spike::sealed_delivery;

const RNSD: &str = "#!/bin/sh\n\
    if [ \"$1\" = --version ]; then echo 'rnsd 1.5.2'; exit 0; fi\n\
    exec sleep 3600\n";

async fn open_station(dir: &Path, adapter: &str) -> Station {
    const PASSPHRASE: &str = "adapter-passphrase";
    let rnsd = dir.join("rnsd");
    std::fs::write(&rnsd, RNSD).unwrap();
    std::fs::set_permissions(&rnsd, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = dir.join("adapter.sh");
    std::fs::write(&script, format!("config_dir=$2\n{adapter}")).unwrap();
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
    let station = open_station(
        dir.path(),
        r#"echo run >> "$config_dir/runs"
n=$(wc -l < "$config_dir/runs" | tr -d ' ')
if [ "$n" = 1 ]; then
  head -c 1 > /dev/null
  echo '[Notice] something happened'
  exec cat > /dev/null
fi
exec cat > "$config_dir/sent-$n"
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
                "delivery_hex": hex(&sealed_delivery(1, &Keypair::generate().public_key())),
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

async fn open_radio_station(dir: &Path, lora: &str) -> anyhow::Result<Station> {
    const PASSPHRASE: &str = "radio-passphrase";
    let rnsd = dir.join("rnsd");
    std::fs::write(&rnsd, RNSD).unwrap();
    std::fs::set_permissions(&rnsd, std::fs::Permissions::from_mode(0o755)).unwrap();
    let data = dir.join("data");
    Station::init(&data, PASSPHRASE).unwrap();
    std::fs::write(
        data.join("config.toml"),
        format!(
            "[network]\nlisten = \"127.0.0.1:0\"\n\n\
             [mobile]\nlisten = \"127.0.0.1:0\"\nadvertise = false\n\n\
             [sidecar]\nenabled = true\nrnsd_path = \"{rnsd}\"\n\n\
             [lora]\n{lora}\n\n\
             [lora.rnode]\nport = \"/dev/null\"\nfrequency_hz = 867200000\ntx_power_dbm = 7\n",
            rnsd = rnsd.display(),
        ),
    )
    .unwrap();
    Station::open(StationParams {
        data_dir: data,
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_generated_radio_is_limited_only_when_the_operator_sets_a_duty_cycle() {
    for (lora, limits) in [
        ("", None),
        ("duty_cycle_percent = 1.0", Some(("1", "33", "0.5"))),
        ("duty_cycle_percent = 10.0", Some(("10", "33", "2"))),
        ("duty_cycle_percent = 0.1", Some(("0.1", "33", "0.05"))),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let station = open_radio_station(dir.path(), lora).await.unwrap();
        let path = dir.path().join("data/reticulum/config");
        let start = std::time::Instant::now();
        let config = loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if text.contains("codingrate = 5\n") && text.ends_with("\n\n") {
                break text;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "no radio config was written: {text}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        station.shutdown().await;
        let line = |key: &str| {
            config
                .lines()
                .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix(" = "))
        };
        assert_eq!(
            (
                line("airtime_limit_long"),
                line("airtime_limit_short"),
                line("announce_cap")
            ),
            (
                limits.map(|l| l.0),
                limits.map(|l| l.1),
                limits.map(|l| l.2)
            ),
            "{lora:?}: {config}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_radio_is_refused_a_duty_cycle_it_would_not_enforce() {
    for duty in ["0.005", "101.0", "nan"] {
        let dir = tempfile::tempdir().unwrap();
        let opened = open_radio_station(dir.path(), &format!("duty_cycle_percent = {duty}")).await;
        let error = match opened {
            Ok(station) => {
                station.shutdown().await;
                panic!("a radio station opened with duty_cycle_percent = {duty}");
            }
            Err(e) => e.to_string(),
        };
        assert!(error.contains("duty_cycle_percent"), "{error}");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
