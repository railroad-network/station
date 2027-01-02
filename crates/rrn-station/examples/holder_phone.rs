use std::process::ExitCode;

use base64::Engine as _;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::{self, RecoveryRequest};
use rrn_station::recovery::{REQUEST_QR_PREFIX, RESPONSE_PREFIX, SHARD_QR_PREFIX};

const MAX_HOLDERS: usize = 8;

fn holder(set: &str, index: usize) -> Keypair {
    let seed = Hash::of(format!("holder-phone:{set}:{index}").as_bytes()).to_bytes();
    Keypair::from_secret(SecretKey::from_bytes(seed))
}

fn payload(line: &str, prefix: &str) -> Option<Vec<u8>> {
    let text = line.trim().strip_prefix(prefix)?;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["addresses", set, count] => {
            let Some(count) = count.parse().ok().filter(|count| *count <= MAX_HOLDERS) else {
                return usage();
            };
            for index in 0..count {
                let address = Address::from_public_key(holder(set, index).public_key());
                println!("{address}");
            }
            ExitCode::SUCCESS
        }
        ["respond", set, request, ref shards @ ..] => respond(set, None, request, shards),
        ["respond-anyway", set, address, request, ref shards @ ..] => {
            let Ok(address) = address.parse::<Address>() else {
                return usage();
            };
            respond(set, Some(address), request, shards)
        }
        _ => usage(),
    }
}

fn respond(set: &str, answer_for: Option<Address>, request: &str, shards: &[&str]) -> ExitCode {
    let Some(mut request) = payload(request, REQUEST_QR_PREFIX)
        .and_then(|bytes| RecoveryRequest::from_bytes(&bytes).ok())
    else {
        eprintln!("that is not a request line");
        return ExitCode::FAILURE;
    };
    if let Some(address) = answer_for {
        request.target_address = address;
    }
    for line in shards {
        let Some(stored) = payload(line, SHARD_QR_PREFIX) else {
            eprintln!("that is not a shard line");
            return ExitCode::FAILURE;
        };
        let response = (0..MAX_HOLDERS).find_map(|index| {
            ceremony::build_response(&stored, holder(set, index).secret_key(), &request).ok()
        });
        if let Some(response) = response {
            let encoded = base64::engine::general_purpose::STANDARD.encode(response);
            println!("{RESPONSE_PREFIX}{encoded}");
        }
    }
    ExitCode::SUCCESS
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: holder-phone addresses <set> <n> | respond <set> <request> <shard>… \
         | respond-anyway <set> <address> <request> <shard>…"
    );
    ExitCode::FAILURE
}
