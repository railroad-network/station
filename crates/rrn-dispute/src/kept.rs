use std::collections::HashMap;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_identity::address::Address;
use rrn_reputation::staking::grace_electorate_asof;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};

use crate::Result;

#[derive(Default)]
struct Kept {
    data_version: i64,
    lists: HashMap<(Hash, u64), (LogEntry, Vec<Address>)>,
    derived: u64,
}

impl Kept {
    fn drop_if_stale(&mut self, data_version: i64) {
        if self.data_version != data_version {
            self.lists.clear();
            self.data_version = data_version;
        }
    }
}

pub(crate) fn inputs(list: &[u8], station: &PublicKey, founders: &[Address]) -> Vec<u8> {
    let mut inputs = Vec::new();
    inputs.extend_from_slice(&(list.len() as u64).to_le_bytes());
    inputs.extend_from_slice(list);
    inputs.extend_from_slice(&station.to_bytes());
    inputs.extend_from_slice(&(founders.len() as u64).to_le_bytes());
    for founder in founders {
        inputs.extend_from_slice(&founder.public_key().to_bytes());
    }
    inputs
}

pub(crate) fn electorate(
    db: &Database,
    founders: &[Address],
    at: i64,
    max_seq: u64,
    station: &PublicKey,
) -> Result<Vec<Address>> {
    let inputs = inputs(b"electorate", station, founders);
    members(db, &inputs, at, max_seq, || {
        Ok(grace_electorate_asof(db, founders, at, max_seq, station)?)
    })
}

pub(crate) fn members(
    db: &Database,
    inputs: &[u8],
    at: i64,
    seq: u64,
    derive: impl FnOnce() -> Result<Vec<Address>>,
) -> Result<Vec<Address>> {
    if db.in_transaction() {
        return derive();
    }
    let data_version = db.data_version()?;
    let Some(entry) = AppendLog::new(db).get(seq)?.filter(|e| e.created_at == at) else {
        return derive();
    };
    let key = (Hash::of(inputs), seq);
    let found = db.with_cache(|kept: &mut Kept| {
        kept.drop_if_stale(data_version);
        kept.lists
            .get(&key)
            .filter(|(at_entry, _)| *at_entry == entry)
            .map(|(_, list)| list.clone())
    });
    if let Some(Some(list)) = found {
        return Ok(list);
    }
    let list = derive()?;
    // A commit by another connection while it was derived can mix two states.
    if db.data_version()? == data_version {
        db.with_cache(|kept: &mut Kept| {
            kept.derived += 1;
            kept.lists.insert(key, (entry, list.clone()));
        });
    }
    Ok(list)
}

#[doc(hidden)]
pub fn derived_count(db: &Database) -> u64 {
    db.with_cache(|kept: &mut Kept| kept.derived).unwrap_or(0)
}
