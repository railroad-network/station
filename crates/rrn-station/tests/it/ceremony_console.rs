use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::Stdio;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rrn_crypto::keypair::Keypair;
use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::{self, RecoveryRequest};
use rrn_station::recovery::{
    decode_request_line, encode_response, HolderShard, REQUEST_QR_PREFIX, SHARD_QR_PREFIX,
};
use rrn_station::storage::layout::VMK_DESCRIPTOR_FILE;
use rrn_station::storage::vmk::{self, Vmk};

use crate::data_dir_lock::station;

fn armed_boot_dir() -> (tempfile::TempDir, Vec<Keypair>, Vec<HolderShard>) {
    let dir = tempfile::tempdir().unwrap();
    let holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let addresses: Vec<String> = holders
        .iter()
        .map(|k| Address::from_public_key(k.public_key()).to_string())
        .collect();
    let (_package, descriptor, shards) = vmk::arm(&Vmk::generate(), &addresses, 2).unwrap();
    descriptor
        .save_to_file(&dir.path().join(VMK_DESCRIPTOR_FILE))
        .unwrap();
    (dir, holders, shards)
}

fn response(request: &RecoveryRequest, shard: &HolderShard, holder: &Keypair) -> String {
    let stored = BASE64
        .decode(shard.qr_payload.strip_prefix(SHARD_QR_PREFIX).unwrap())
        .unwrap();
    encode_response(&ceremony::build_response(&stored, holder.secret_key(), request).unwrap())
}

#[test]
fn unlock_keeps_the_good_answers_and_asks_only_for_more() {
    let (dir, holders, shards) = armed_boot_dir();
    let mut unlock = station(dir.path(), &["unlock"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(unlock.stderr.take().unwrap());

    let request = loop {
        let mut line = String::new();
        assert!(stderr.read_line(&mut line).unwrap() > 0, "no request shown");
        if let Some(at) = line.find(REQUEST_QR_PREFIX) {
            let request_line = line[at..].trim_end().trim_end_matches(')');
            break RecoveryRequest::from_bytes(&decode_request_line(request_line).unwrap())
                .unwrap();
        }
    };

    let mut stdin = unlock.stdin.take().unwrap();
    let first = response(&request, &shards[0], &holders[0]);
    let second = response(&request, &shards[1], &holders[1]);
    // One answer and a bad one, then a second Enter and a stray line, then the
    // other answer.
    write!(
        stdin,
        "{first}\nrrnrecover-resp:not-base64\n\n\nnot a response\n\n{second}\n\n"
    )
    .unwrap();
    drop(stdin);

    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    unlock.wait().unwrap();
    assert!(
        rest.contains("the volume key is rebuilt"),
        "the first holder's answer was not kept: {rest}"
    );
}

#[test]
fn unlock_gives_up_when_its_input_closes() {
    let (dir, _holders, _shards) = armed_boot_dir();
    let mut unlock = station(dir.path(), &["unlock"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = unlock.stdin.take().unwrap();
    stdin.write_all(b"rrnrecover-resp:not-base64\n\n").unwrap();
    drop(stdin);

    let output = unlock.wait_with_output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("reconstruct the volume key"), "{stderr}");
}

#[test]
fn vmk_refresh_checks_the_new_holders_before_the_ceremony() {
    let (dir, _holders, _shards) = armed_boot_dir();
    let holder = Address::from_public_key(Keypair::generate().public_key()).to_string();

    let output = station(
        dir.path(),
        &[
            "vmk",
            "refresh",
            "--holder",
            &holder,
            "--holder",
            &holder,
            "--threshold",
            "2",
        ],
    )
    .output()
    .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("listed more than once"), "{stderr}");
    assert!(!stderr.contains(REQUEST_QR_PREFIX), "{stderr}");
}
