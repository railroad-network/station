//! `station enroll` ending an enrollment, driven through the real `station`
//! binary against a running station (ADR-0049).

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use rrn_crypto::keypair::Keypair;
use rrn_identity::address::Address;

use crate::data_dir_lock::{start, station, write_config};
use rrn_station::station::Station;

fn answered(mut command: Command, answer: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that never asks has closed its end, which is not a failure.
    let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
    child.wait_with_output().unwrap()
}

fn enroll(dir: &Path, args: &[&str], answer: &str) -> (bool, String, String) {
    let mut all = vec!["enroll"];
    all.extend_from_slice(args);
    let out = answered(station(dir, &all), answer);
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn an_enrollment_is_ended_only_by_name_and_only_once_agreed() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    Station::init(&dir, crate::data_dir_lock::PASSPHRASE).unwrap();
    write_config(&dir, 0);
    let _daemon = start(&dir);
    let member = Address::from_public_key(Keypair::generate().public_key()).to_string();
    assert!(enroll(&dir, &[&member], "").0);
    let listed = || enroll(&dir, &["--list"], "").1;
    let row = listed();
    assert!(
        row.contains(&member) && row.contains("not established, not anchored"),
        "{row}"
    );

    let (ok, _, said) = enroll(&dir, &[&member, "--revoke"], "y\n");
    assert!(!ok);
    assert!(
        said.contains("--retire-key") && said.contains("--revoke-fake"),
        "{said}"
    );

    for (flag, answer) in [("--retire-key", "n\n"), ("--revoke-fake", "")] {
        let (ok, _, said) = enroll(&dir, &[&member, flag], answer);
        assert!(!ok, "{said}");
        assert!(said.contains("End this enrollment? [y/N]"), "{said}");
        assert!(
            said.contains("Established members: 0 now, 0 after."),
            "{said}"
        );
        assert!(said.contains("nothing was changed"), "{said}");
    }
    assert!(listed().contains(&member));

    let (ok, _, said) = enroll(&dir, &[&member, "--retire-key"], "yes\n");
    assert!(ok, "{said}");
    assert!(!listed().contains(&member));

    let (ok, _, said) = enroll(&dir, &[&member, "--revoke-fake", "--yes"], "");
    assert!(ok, "{said}");
    assert!(!said.contains("[y/N]"), "{said}");
}
