use std::process::Command;

use rrn_station::station::{Station, StationParams, DB_FILE};
use rrn_station::Clock;

const PASSPHRASE: &str = "version-test";

#[test]
fn version_names_the_commit() {
    let out = Command::new(env!("CARGO_BIN_EXE_station"))
        .arg("--version")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let head = concat!("station ", env!("CARGO_PKG_VERSION"), " (");
    let built_from = text
        .trim_end()
        .strip_prefix(head)
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("no commit in {text:?}"));
    let commit = built_from.strip_suffix(", modified").unwrap_or(built_from);
    assert!(
        built_from == "commit unknown"
            || (commit.len() == 12 && commit.bytes().all(|b| b.is_ascii_hexdigit())),
        "no commit in {text:?}"
    );
}

#[tokio::test]
async fn a_writer_or_a_replica_refuses_a_ledger_from_a_newer_build() {
    for role in ["writer", "replica"] {
        let dir = tempfile::tempdir().unwrap();
        Station::init(dir.path(), PASSPHRASE).unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            format!(
                "[network]\nlisten = \"127.0.0.1:0\"\nrole = \"{role}\"\n\n\
                 [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n"
            ),
        )
        .unwrap();
        let open = || {
            Station::open(StationParams {
                data_dir: dir.path().to_path_buf(),
                passphrase: PASSPHRASE.into(),
                clock: Clock::system(),
            })
        };

        for _ in 0..2 {
            open().await.unwrap().shutdown().await;
        }

        rusqlite::Connection::open(dir.path().join(DB_FILE))
            .unwrap()
            .execute(
                "INSERT INTO _migrations (version, applied_at, checksum) VALUES (999, 0, x'')",
                [],
            )
            .unwrap();
        let refusal = match open().await {
            Ok(_) => panic!("a {role} opened a ledger from a newer build"),
            Err(e) => format!("{e:#}"),
        };
        assert!(refusal.contains("newer build"), "{role}: {refusal}");
    }
}
