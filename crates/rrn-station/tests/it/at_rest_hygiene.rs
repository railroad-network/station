use std::path::Path;

use rrn_station::station::{Station, StationParams};
use rrn_station::storage::admin;
use rrn_station::Clock;

const PASSPHRASE: &str = "hygiene-test";

fn write_config(dir: &Path) {
    std::fs::write(
        dir.join("config.toml"),
        "[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n",
    )
    .unwrap();
}

fn params(dir: &Path) -> StationParams {
    StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_tightens_dirs_and_the_socket() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

    let station = Station::open(params(dir.path())).await.unwrap();

    assert_eq!(mode(dir.path()), 0o700, "open narrows the data dir");
    assert_eq!(
        mode(station.socket_path()),
        0o600,
        "the socket is owner-only"
    );
    station.shutdown().await;
}

/// A rolled-back `encrypt-in-place` removes the descriptor and, when it can,
/// the container, so a cleanly rolled-back station still starts. One whose
/// container could not be removed is half-migrated, and refusing it is correct.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_artifacts_without_the_profile_fail_closed() {
    for artifact in ["state.img", "vmk.descriptor"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(artifact), b"").unwrap();
        let config = dir.path().join("config.toml");
        let refused = |err: anyhow::Error| {
            let msg = format!("{err:#}");
            assert!(
                msg.contains(artifact) && msg.contains("does not select the encrypted profile"),
                "{msg}"
            );
        };

        refused(Station::open(params(dir.path())).await.err().unwrap());
        assert!(!config.exists(), "open must not write a default config");

        refused(Station::init(dir.path(), PASSPHRASE).unwrap_err());
        assert!(!config.exists(), "init must not write a default config");
        assert!(!dir.path().join("wallet.rrnwallet").exists());

        refused(admin::status(dir.path()).err().unwrap());

        write_config(dir.path());
        refused(Station::open(params(dir.path())).await.err().unwrap());
    }
}

/// `encrypt-in-place` died after provisioning but before it switched the
/// config: the plaintext station is the only copy whose key still exists, so
/// the refusal must say so and must not send the operator to an encrypted
/// config, under which the leftover check would ask them to shred it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_migration_keeps_the_plaintext_station() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    std::fs::write(dir.path().join("state.img"), b"").unwrap();
    std::fs::create_dir(dir.path().join("state")).unwrap();

    let check = |err: anyhow::Error| {
        let msg = format!("{err:#}");
        assert!(msg.contains("was interrupted"), "{msg}");
        assert!(
            msg.contains("are intact and are the only usable copy"),
            "{msg}"
        );
        assert!(
            msg.contains("do not install an encrypted-profile config.toml"),
            "{msg}"
        );
        assert!(!msg.contains("put back the boot-dir config.toml"), "{msg}");
        assert!(msg.contains("rerun `station encrypt-in-place`"), "{msg}");
    };
    check(Station::open(params(dir.path())).await.err().unwrap());
    check(admin::status(dir.path()).err().unwrap());
    assert!(dir.path().join("wallet.rrnwallet").exists());
    assert!(dir.path().join("station.db").exists());
}
