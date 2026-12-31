//! The end-to-end social-recovery ritual: turn a wallet into a distributable
//! recovery package, and rebuild the wallet from gathered shards.
//!
//! [`RecoveryPackage::create`] splits the wallet's secret key into one sealed
//! shard per holder (Shamir split + per-holder encryption) and records the
//! parameters and the original address. The package is persisted as canonical
//! CBOR (`.rrnrecovery`) and distributed: each holder keeps their own
//! [`EncryptedShard`] plus the public metadata. When recovery is needed, any `K`
//! holders decrypt their shards ([`super::encryption::decrypt_shard`]) and hand
//! the [`RawShard`]s back; [`reconstruct_wallet`] interpolates the secret and
//! rebuilds a working wallet, verifying the recovered address matches the one
//! the package was created for.
//!
//! # The package is deliberately not encrypted as a whole
//!
//! Only the individual shards are confidential. The package's metadata
//! (threshold, total, the original address, creation time) is readable so a
//! holder can see what is being asked of them. Confidentiality of the *key* lives
//! entirely in the per-shard encryption and the `K`-of-`N` threshold.

use std::collections::BTreeMap;
use std::path::Path;

use dcbor::prelude::*;
use rand_core::OsRng;
use zeroize::Zeroize;

use rrn_crypto::keypair::{Keypair, PublicKey, SecretKey};
use rrn_crypto::serialize::{checked_from_data, from_canonical_bytes, to_canonical_bytes};

use crate::address::Address;
use crate::wallet::WalletContents;

use super::encryption::{encrypt_shard, EncryptedShard, ShardCryptoError};
use super::shamir::{
    reconstruct_secret, split_secret, RawShard, ReconstructError, SplitError, MAX_SHARES,
};

/// File extension for a saved recovery package.
pub const RECOVERY_EXTENSION: &str = "rrnrecovery";

/// CBOR map keys for a distributable shard payload
/// ([`RecoveryPackage::shard_payload`]). This is a **cross-surface wire
/// format**: the mobile holder-receive flow parses exactly these keys (see the
/// mobile app's `recoveryShard.ts` / `parse_shard_payload` in `rrn-mobile-ffi`),
/// so they must not change without updating every consumer.
const KEY_ADDRESS: &str = "address";
const KEY_THRESHOLD: &str = "threshold";
const KEY_TOTAL: &str = "total";
const KEY_SHARD: &str = "shard";

/// Public, non-secret metadata describing a recovery package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMetadata {
    /// The address of the identity this package recovers. The reconstructed
    /// wallet's derived address must equal this, or recovery is rejected.
    pub original_address: Address,
    /// Unix seconds when the package was created.
    pub created_at: i64,
}

/// A complete, distributable recovery package: the sealed shards plus the
/// parameters needed to reconstruct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPackage {
    /// `K` — how many decrypted shards are required to reconstruct.
    pub threshold: u8,
    /// `N` — how many shards (and holders) the secret was split across.
    pub total: u8,
    /// One sealed shard per holder, in holder order.
    pub shards: Vec<EncryptedShard>,
    /// Public metadata (original address, creation time).
    pub recovery_metadata: RecoveryMetadata,
}

/// Errors from creating, persisting, or reconstructing a recovery package.
#[derive(thiserror::Error, Debug)]
pub enum RecoveryError {
    /// More holders were supplied than the [`MAX_SHARES`] cap allows.
    #[error("too many holders: {holders} (max {max})")]
    TooManyHolders {
        /// The number of holder keys supplied.
        holders: usize,
        /// The cap ([`MAX_SHARES`]).
        max: u8,
    },
    /// The same holder key was supplied twice.
    #[error("holder number {position} repeats an earlier one")]
    DuplicateHolder {
        /// The second occurrence, counting from 1.
        position: usize,
    },
    /// More answers or shards were supplied than one split can produce.
    #[error("too many responses (max {MAX_SHARES})")]
    TooManyResponses,
    /// The split parameters were invalid (e.g. threshold below 2 or above the
    /// holder count).
    #[error("invalid split parameters: {0}")]
    Split(#[from] SplitError),
    /// Reconstruction from the supplied shards failed.
    #[error("reconstruction failed: {0}")]
    Reconstruct(#[from] ReconstructError),
    /// A shard could not be sealed to its holder.
    #[error("shard encryption failed: {0}")]
    ShardCrypto(#[from] ShardCryptoError),
    /// The reconstructed wallet's address does not match the package's
    /// `original_address` — the shards were wrong, insufficient, or from a
    /// different identity.
    #[error("reconstructed address does not match the recovery package")]
    AddressMismatch,
    /// Too few (or wrong) responses gathered so far to rebuild the key: the
    /// requester-side ceremony ([`super::ceremony::RecoverySession`]) reports
    /// this rather than a wrong key when the shards on hand do not interpolate
    /// to the target — the requester does not know `K`, so "gather more" is the
    /// only honest answer.
    #[error("not enough matching responses yet to reconstruct")]
    NeedMoreResponses,
    /// A filesystem error reading or writing the package.
    #[error("recovery package io error: {0}")]
    Io(#[from] std::io::Error),
    /// The package file was not valid canonical CBOR or had the wrong shape.
    #[error("corrupt recovery package: {0}")]
    Corrupt(String),
    /// A shard index passed to [`RecoveryPackage::shard_payload`] was outside
    /// `0..shards.len()`.
    #[error("shard index out of range")]
    ShardIndexOutOfRange,
}

impl RecoveryPackage {
    /// Builds a recovery package: splits `wallet`'s secret key into one sealed
    /// shard per entry in `holder_pubkeys`, requiring `threshold` to reconstruct.
    ///
    /// The number of holders is the total `N`; `threshold` (`K`) must satisfy
    /// `2 <= K <= N <= MAX_SHARES`.
    pub fn create(
        wallet: &WalletContents,
        holder_pubkeys: &[PublicKey],
        threshold: u8,
    ) -> Result<Self, RecoveryError> {
        let total = holder_pubkeys.len();
        if total > MAX_SHARES as usize {
            return Err(RecoveryError::TooManyHolders {
                holders: total,
                max: MAX_SHARES,
            });
        }
        let total = total as u8;
        // One person holding two shards counts twice toward the threshold.
        for (i, holder) in holder_pubkeys.iter().enumerate() {
            if holder_pubkeys[..i].contains(holder) {
                return Err(RecoveryError::DuplicateHolder { position: i + 1 });
            }
        }

        // Split the secret seed, taking care to wipe the plaintext copy whether
        // or not the split succeeds.
        let mut secret = wallet.secret_key.to_bytes();
        let split = split_secret(&secret, threshold, total, &mut OsRng);
        secret.zeroize();
        let raw_shards = split?;

        // Seal each raw shard to its holder. The raw shards are zeroized on drop
        // (RawShard's Drop) once this scope ends.
        let mut shards = Vec::with_capacity(raw_shards.len());
        for (raw, holder) in raw_shards.iter().zip(holder_pubkeys) {
            shards.push(encrypt_shard(raw, holder)?);
        }

        Ok(Self {
            threshold,
            total,
            shards,
            recovery_metadata: RecoveryMetadata {
                original_address: wallet.address,
                created_at: now_secs(),
            },
        })
    }

    /// Re-issues the recovery package to a new set of holders (and possibly a
    /// new threshold), revoking the old shards.
    ///
    /// This is a **completely fresh split** of the *same* secret key: new random
    /// coefficients, so the new shards are mathematically unrelated to the old
    /// ones — an old shard cannot be combined with new shards to reconstruct.
    /// The underlying secret (and thus the identity and its address) never
    /// changes; that continuity is the whole point. Use this when a relationship
    /// with a holder deteriorates: re-issue to a new holder set and stop honoring
    /// the old shards.
    ///
    /// Invalidating the *distribution* of the old shards is the caller's
    /// responsibility — a holder who kept their old shard can still try to use
    /// it, but it is now useless without `K-1` other *old* shards (which the new
    /// holder set does not have).
    ///
    /// `wallet` must be the identity this package was created for, or the refresh
    /// is rejected ([`RecoveryError::AddressMismatch`]).
    pub fn refresh(
        &self,
        wallet: &WalletContents,
        new_holder_pubkeys: &[PublicKey],
        new_threshold: u8,
    ) -> Result<Self, RecoveryError> {
        if wallet.address != self.recovery_metadata.original_address {
            return Err(RecoveryError::AddressMismatch);
        }
        Self::create(wallet, new_holder_pubkeys, new_threshold)
    }

    /// Writes the package to `path` as canonical CBOR, atomically and
    /// owner-only (`0o600` on Unix).
    pub fn save_to_file(&self, path: &Path) -> Result<(), RecoveryError> {
        crate::private_file::write_private_atomic(path, &to_canonical_bytes(self.clone()))?;
        Ok(())
    }

    /// Reads and decodes a package from `path`.
    pub fn load_from_file(path: &Path) -> Result<Self, RecoveryError> {
        let bytes = std::fs::read(path)?;
        from_canonical_bytes(&bytes).map_err(|e| RecoveryError::Corrupt(e.to_string()))
    }

    /// The self-contained, distributable payload for the shard at `index`:
    /// canonical CBOR of `{address, threshold, total, shard}`.
    ///
    /// A holder receives this (typically by scanning a QR) and stores it; it
    /// carries the shard sealed to that holder plus the public metadata needed
    /// to route it and later reconstruct. Only the addressed holder's secret key
    /// can open the sealed shard, so the payload is safe to move over an
    /// untrusted channel. Valid indices are `0..self.shards.len()`.
    ///
    /// This is the byte format the mobile holder-receive flow parses, so both
    /// the phone (via `rrn-mobile-ffi`) and the station produce it here.
    pub fn shard_payload(&self, index: usize) -> Result<Vec<u8>, RecoveryError> {
        let shard = self
            .shards
            .get(index)
            .ok_or(RecoveryError::ShardIndexOutOfRange)?;
        let mut map = Map::new();
        map.insert(KEY_ADDRESS, self.recovery_metadata.original_address);
        map.insert(KEY_THRESHOLD, self.threshold as u64);
        map.insert(KEY_TOTAL, self.total as u64);
        map.insert(KEY_SHARD, shard.clone());
        Ok(to_canonical_bytes(map))
    }
}

/// Reconstructs the wallet from `decrypted_shards` (at least `threshold` of the
/// holders' opened shards).
///
/// As [`reconstruct_wallet_for_address`], against the package's
/// `original_address`. The recovered wallet carries the secret key and address;
/// the original `metadata` and creation time are not in the package and are not
/// restored (creation time is set to the package's).
pub fn reconstruct_wallet(
    package: &RecoveryPackage,
    decrypted_shards: &[RawShard],
) -> Result<WalletContents, RecoveryError> {
    reconstruct_wallet_for_address_at(
        decrypted_shards,
        &package.recovery_metadata.original_address,
        package.recovery_metadata.created_at,
    )
}

/// Reconstructs the wallet from `decrypted_shards` and verifies the recovered
/// address equals `expected` — the package-free counterpart to
/// [`reconstruct_wallet`], for a caller that learns the expected address from a
/// backup archive or a persisted package rather than carrying the whole package.
///
/// Wrong shards among enough good ones are left out: subsets are tried until one
/// rebuilds `expected`. Too few good shards rebuild only other keys, whose
/// addresses do not match, and are rejected.
pub fn reconstruct_wallet_for_address(
    decrypted_shards: &[RawShard],
    expected: &Address,
) -> Result<WalletContents, RecoveryError> {
    reconstruct_wallet_for_address_at(decrypted_shards, expected, now_secs())
}

/// [`reconstruct_wallet_for_address`] with the recovered wallet's `created_at`
/// supplied by the caller rather than read from the system clock, so a test
/// sets the timestamp deterministically. The reconstructed identity is the
/// same whatever `now` is; only the cosmetic `created_at` differs.
pub fn reconstruct_wallet_for_address_at(
    decrypted_shards: &[RawShard],
    expected: &Address,
    now: i64,
) -> Result<WalletContents, RecoveryError> {
    find_wallet(decrypted_shards, expected, now).map(|(wallet, _unused)| wallet)
}

/// The core count of the small computers a station runs on.
const MAX_SEARCH_THREADS: usize = 4;

/// Searches subsets of `shards` for one that rebuilds `expected`, and also
/// returns the positions of the shards left out of it.
///
/// Larger subsets go first, so a few bad shards are found in few tries. Fewer
/// than `2^MAX_SHARES` subsets are tried.
///
/// The key is always right. The positions do not say who is at fault: a
/// threshold of shards from an earlier split rebuilds the same key, and the
/// current ones may then be the ones left out.
pub(super) fn find_wallet(
    shards: &[RawShard],
    expected: &Address,
    now: i64,
) -> Result<(WalletContents, Vec<usize>), RecoveryError> {
    let n = shards.len();
    if n > usize::from(MAX_SHARES) {
        return Err(RecoveryError::TooManyResponses);
    }
    if n < 2 {
        return Err(ReconstructError::InsufficientShards.into());
    }

    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_SEARCH_THREADS);
    for size in (2..=n).rev() {
        // A worker returns which subset worked, never the key: a thread's result
        // waits in a heap block that is freed without being wiped.
        let found = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|first| {
                    scope.spawn(move || {
                        let mut subset = Vec::with_capacity(size);
                        (0u32..1 << n)
                            .filter(|picks| picks.count_ones() as usize == size)
                            .skip(first)
                            .step_by(threads)
                            .find(|&picks| key_for(shards, picks, &mut subset, expected).is_some())
                    })
                })
                .collect();
            // The lowest subset, so the answer does not depend on the thread count.
            workers
                .into_iter()
                .filter_map(|worker| worker.join().expect("subset search does not panic"))
                .min()
        });
        if let Some(picks) = found {
            let secret_key = key_for(shards, picks, &mut Vec::with_capacity(size), expected)
                .expect("the subset that matched matches again");
            let wallet = WalletContents {
                secret_key,
                address: *expected,
                created_at: now,
                metadata: BTreeMap::new(),
            };
            return Ok((wallet, (0..n).filter(|i| picks & (1 << i) == 0).collect()));
        }
    }
    Err(RecoveryError::AddressMismatch)
}

/// The key that the shards chosen by the bits of `picks` interpolate to, if it is
/// the one behind `expected`. `subset` is scratch space for the chosen shards.
fn key_for(
    shards: &[RawShard],
    picks: u32,
    subset: &mut Vec<RawShard>,
    expected: &Address,
) -> Option<SecretKey> {
    subset.clear();
    subset.extend(
        (0..shards.len())
            .filter(|i| picks & (1 << i) != 0)
            .map(|i| shards[i].clone()),
    );
    let mut secret = reconstruct_secret(subset).ok()?;
    let secret_key = SecretKey::from_bytes(secret);
    secret.zeroize();
    let public = Keypair::from_secret(secret_key.clone()).public_key();
    (public == *expected.public_key()).then_some(secret_key)
}

/// The parsed contents of a distributable shard payload
/// ([`RecoveryPackage::shard_payload`]): its public routing metadata plus the
/// holder's sealed shard.
#[derive(Clone, Debug)]
pub struct ParsedShard {
    /// The identity this shard helps recover.
    pub original_address: Address,
    /// `K` — holders required to reconstruct.
    pub threshold: u8,
    /// `N` — total holders.
    pub total: u8,
    /// The shard sealed to its holder.
    pub shard: EncryptedShard,
}

/// Parses a distributable shard payload back into its metadata and sealed shard.
///
/// The single parser for the `{address, threshold, total, shard}` wire format,
/// used by the mobile holder-receive flow and the recovery ceremony alike.
pub fn parse_shard_payload(payload: &[u8]) -> Result<ParsedShard, RecoveryError> {
    let cbor = checked_from_data(payload)
        .map_err(|e| RecoveryError::Corrupt(format!("not canonical CBOR: {e}")))?;
    let map = match cbor.into_case() {
        CBORCase::Map(map) => map,
        _ => return Err(RecoveryError::Corrupt("shard payload is not a map".into())),
    };
    let corrupt = |what: &str| RecoveryError::Corrupt(format!("shard payload: {what}"));
    let original_address = map
        .extract::<&str, Address>(KEY_ADDRESS)
        .map_err(|_| corrupt("address"))?;
    let threshold = u8::try_from(
        map.extract::<&str, u64>(KEY_THRESHOLD)
            .map_err(|_| corrupt("threshold"))?,
    )
    .map_err(|_| corrupt("threshold range"))?;
    let total = u8::try_from(
        map.extract::<&str, u64>(KEY_TOTAL)
            .map_err(|_| corrupt("total"))?,
    )
    .map_err(|_| corrupt("total range"))?;
    let shard = map
        .extract::<&str, EncryptedShard>(KEY_SHARD)
        .map_err(|_| corrupt("shard"))?;
    Ok(ParsedShard {
        original_address,
        threshold,
        total,
        shard,
    })
}

fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// --- canonical CBOR ---------------------------------------------------------

impl From<RecoveryMetadata> for CBOR {
    fn from(m: RecoveryMetadata) -> Self {
        let mut map = Map::new();
        map.insert("address", m.original_address);
        map.insert("created_at", m.created_at);
        map.into()
    }
}

impl TryFrom<CBOR> for RecoveryMetadata {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> core::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(RecoveryMetadata {
            original_address: map.extract::<&str, Address>("address")?,
            created_at: map.extract::<&str, i64>("created_at")?,
        })
    }
}

impl From<RecoveryPackage> for CBOR {
    fn from(p: RecoveryPackage) -> Self {
        let shards: Vec<CBOR> = p.shards.into_iter().map(Into::into).collect();
        let mut map = Map::new();
        map.insert("threshold", p.threshold as u64);
        map.insert("total", p.total as u64);
        map.insert("shards", shards);
        map.insert("metadata", p.recovery_metadata);
        map.into()
    }
}

impl TryFrom<CBOR> for RecoveryPackage {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> core::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let shards_cbor = map.extract::<&str, CBOR>("shards")?;
        let shards = match shards_cbor.into_case() {
            CBORCase::Array(items) => items
                .into_iter()
                .map(EncryptedShard::try_from)
                .collect::<core::result::Result<Vec<_>, _>>()?,
            _ => return Err(dcbor::Error::WrongType),
        };
        let threshold = u8::try_from(map.extract::<&str, u64>("threshold")?)
            .map_err(|_| dcbor::Error::WrongType)?;
        let total = u8::try_from(map.extract::<&str, u64>("total")?)
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(RecoveryPackage {
            threshold,
            total,
            shards,
            recovery_metadata: map.extract::<&str, RecoveryMetadata>("metadata")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::encryption::decrypt_shard;

    /// A wallet plus the keypairs of `n` holders.
    fn wallet_and_holders(n: usize) -> (WalletContents, Vec<Keypair>) {
        let wallet = WalletContents::create_new();
        let holders: Vec<Keypair> = (0..n).map(|_| Keypair::generate()).collect();
        (wallet, holders)
    }

    fn holder_pubkeys(holders: &[Keypair]) -> Vec<PublicKey> {
        holders.iter().map(|h| h.public_key()).collect()
    }

    #[test]
    fn full_create_distribute_recover_signs_as_original() {
        let (wallet, holders) = wallet_and_holders(5);
        let original_pub = Keypair::from_secret(wallet.secret_key.clone()).public_key();
        let original_addr = wallet.address;

        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 3).unwrap();
        assert_eq!(package.threshold, 3);
        assert_eq!(package.total, 5);
        assert_eq!(package.shards.len(), 5);

        // Three holders (indices 0, 2, 4) decrypt their shards.
        let decrypted: Vec<RawShard> = [0usize, 2, 4]
            .iter()
            .map(|&i| decrypt_shard(&package.shards[i], holders[i].secret_key()).unwrap())
            .collect();

        let recovered = reconstruct_wallet(&package, &decrypted).unwrap();
        assert_eq!(recovered.address, original_addr);

        // The recovered wallet signs as the original identity.
        let recovered_kp = Keypair::from_secret(recovered.secret_key.clone());
        let sig = recovered_kp.sign(b"recovered and signing");
        assert!(original_pub.verify(b"recovered and signing", &sig).is_ok());
    }

    #[test]
    fn save_then_load_roundtrips_the_package() {
        let (wallet, holders) = wallet_and_holders(4);
        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 2).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alice.rrnrecovery");
        package.save_to_file(&path).unwrap();
        let loaded = RecoveryPackage::load_from_file(&path).unwrap();
        assert_eq!(package, loaded);

        // Shards from the loaded package still decrypt and reconstruct.
        let decrypted: Vec<RawShard> = (0..2)
            .map(|i| decrypt_shard(&loaded.shards[i], holders[i].secret_key()).unwrap())
            .collect();
        let recovered = reconstruct_wallet(&loaded, &decrypted).unwrap();
        assert_eq!(recovered.address, wallet.address);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_package_is_saved_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let (wallet, holders) = wallet_and_holders(3);
        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 2).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alice.rrnrecovery");
        let stale = dir.path().join("alice.rrnrecovery.tmp");
        std::fs::write(&stale, b"junk").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();

        package.save_to_file(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode was {mode:o}");
        assert!(!stale.exists(), "no .tmp may remain after a save");
        assert_eq!(RecoveryPackage::load_from_file(&path).unwrap(), package);
    }

    #[test]
    fn too_many_holders_is_rejected() {
        let (wallet, holders) = wallet_and_holders(17);
        let err = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 3).unwrap_err();
        assert!(matches!(
            err,
            RecoveryError::TooManyHolders { holders: 17, .. }
        ));
    }

    #[test]
    fn threshold_below_two_is_rejected() {
        let (wallet, holders) = wallet_and_holders(5);
        let err = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 1).unwrap_err();
        assert!(matches!(
            err,
            RecoveryError::Split(SplitError::InvalidThreshold)
        ));
    }

    #[test]
    fn refresh_to_new_holders_still_recovers_original() {
        let (wallet, holders) = wallet_and_holders(3);
        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 2).unwrap();

        // Re-issue to a fresh set of holders, with a new threshold.
        let new_holders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        let refreshed = package
            .refresh(&wallet, &holder_pubkeys(&new_holders), 3)
            .unwrap();
        assert_eq!(refreshed.total, 4);
        assert_eq!(refreshed.threshold, 3);
        assert_eq!(refreshed.recovery_metadata.original_address, wallet.address);

        // Recover from the new shards → still the original identity.
        let decrypted: Vec<RawShard> = (0..3)
            .map(|i| decrypt_shard(&refreshed.shards[i], new_holders[i].secret_key()).unwrap())
            .collect();
        let recovered = reconstruct_wallet(&refreshed, &decrypted).unwrap();
        assert_eq!(recovered.address, wallet.address);
    }

    #[test]
    fn old_and_new_shards_do_not_combine() {
        let (wallet, holders) = wallet_and_holders(3);
        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 2).unwrap();
        let new_holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let refreshed = package
            .refresh(&wallet, &holder_pubkeys(&new_holders), 2)
            .unwrap();

        // One OLD shard (index 1) + one NEW shard (index 2): distinct indices, so
        // interpolation proceeds — but the shards lie on *different* polynomials,
        // so it reconstructs to a different key, caught by the address check.
        let old_shard = decrypt_shard(&package.shards[0], holders[0].secret_key()).unwrap();
        let new_shard = decrypt_shard(&refreshed.shards[1], new_holders[1].secret_key()).unwrap();
        let mixed = vec![old_shard, new_shard];

        let err = reconstruct_wallet(&refreshed, &mixed).unwrap_err();
        assert!(matches!(err, RecoveryError::AddressMismatch), "{err:?}");
    }

    #[test]
    fn refresh_rejects_a_different_identity() {
        let (wallet, holders) = wallet_and_holders(3);
        let package = RecoveryPackage::create(&wallet, &holder_pubkeys(&holders), 2).unwrap();
        let (other_wallet, other_holders) = wallet_and_holders(3);
        let err = package
            .refresh(&other_wallet, &holder_pubkeys(&other_holders), 2)
            .unwrap_err();
        assert!(matches!(err, RecoveryError::AddressMismatch), "{err:?}");
    }

    #[test]
    fn wrong_shards_fail_with_address_mismatch() {
        // Reconstructing a different identity's package with this identity's
        // shards (or too few) yields a different key, caught by the address
        // check. Here we recover one wallet but check against another package.
        let (wallet_a, holders_a) = wallet_and_holders(3);
        let package_a = RecoveryPackage::create(&wallet_a, &holder_pubkeys(&holders_a), 2).unwrap();

        let (wallet_b, holders_b) = wallet_and_holders(3);
        let package_b = RecoveryPackage::create(&wallet_b, &holder_pubkeys(&holders_b), 2).unwrap();

        // Decrypt A's shards, but try to reconstruct against B's package.
        let decrypted_a: Vec<RawShard> = (0..2)
            .map(|i| decrypt_shard(&package_a.shards[i], holders_a[i].secret_key()).unwrap())
            .collect();
        let err = reconstruct_wallet(&package_b, &decrypted_a).unwrap_err();
        assert!(matches!(err, RecoveryError::AddressMismatch), "{err:?}");
    }

    #[test]
    fn one_person_cannot_hold_two_pieces() {
        let (wallet, holders) = wallet_and_holders(2);
        let [a, b] = [holders[0].public_key(), holders[1].public_key()];
        let err = RecoveryPackage::create(&wallet, &[a, b, a], 2).unwrap_err();
        assert!(
            matches!(err, RecoveryError::DuplicateHolder { position: 3 }),
            "{err:?}"
        );
    }
}
