//! FFI wrapper for social recovery.
//!
//! Thin marshalling over `rrn_identity::recovery` — no cryptographic logic of
//! its own. The mobile owner builds a [`RecoveryPackage`] from their wallet and
//! a set of holder addresses, then reads one self-contained *shard payload* per
//! holder to distribute (as a QR). A holder's app calls [`parse_shard_payload`]
//! to read the non-secret routing metadata off a scanned payload so it can
//! confirm the shard is addressed to it and file it under the original address.
//!
//! # What does not cross the boundary
//!
//! No secret ever crosses. [`RecoveryPackage::create`] takes an opaque
//! [`WalletContents`] handle, splits and seals entirely inside Rust, and only
//! the per-holder *sealed* shard payloads leave. `parse_shard_payload` reads
//! metadata only. [`RecoverySession`] — the requester side, run on the device
//! rebuilding its *own* identity — keeps the ephemeral recovery secret and the
//! reconstructed key inside Rust: it hands back only the finished
//! [`WalletContents`] handle, exactly like [`WalletContents::create_new`]. A
//! member's key is reconstructed on the member's own device and never reaches
//! the station (ADR-0006).

use std::sync::{Arc, Mutex};

use futures_channel::oneshot;

use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::{
    self, RecoveryRequest, RecoverySession as CoreRecoverySession,
};
use rrn_identity::recovery::flow::{
    parse_shard_payload as core_parse_shard_payload, RecoveryError as CoreRecoveryError,
    RecoveryPackage as CoreRecoveryPackage,
};
use rrn_identity::recovery::shamir::MAX_SHARES;

use crate::WalletContents;

/// Error surfaced across the FFI boundary for recovery operations.
///
/// Flat and coarse by design, like the other FFI error enums: the mobile UI
/// does not branch on the crate-local detail. Several `RecoveryError` variants
/// of the underlying crate cannot arise on this surface (it does no file I/O)
/// and are folded into `Internal` rather than widening the enum.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// More holders were supplied than the split cap (16) allows.
    #[error("too many holders")]
    TooManyHolders,
    /// The threshold/total split parameters were invalid (e.g. K below 2 or
    /// above N).
    #[error("invalid recovery parameters")]
    InvalidParameters,
    /// A holder address string was not a valid `rrn1…` address.
    #[error("invalid holder address")]
    InvalidHolderAddress,
    /// A shard index passed to `shard_payload` was outside `0..shard_count`.
    #[error("shard index out of range")]
    ShardIndexOutOfRange,
    /// A shard could not be sealed to its holder.
    #[error("shard encryption failed")]
    Encryption,
    /// A shard payload was not valid canonical CBOR or had the wrong shape.
    #[error("corrupt shard payload")]
    Corrupt,
    /// A held shard is for a different identity than a recovery request targets.
    #[error("shard is for a different identity")]
    AddressMismatch,
    /// Too few (or wrong) responses gathered so far to rebuild the key — the
    /// recovering device should scan another holder's response and try again.
    #[error("not enough matching responses yet")]
    NeedMoreResponses,
    /// An unexpected error from the recovery core, or a search that stopped
    /// without a result. Not expected to happen.
    #[error("internal recovery error")]
    Internal,
    /// The session already holds [`max_recovery_responses`] answers and cannot
    /// take another. Only a new session, with a new request, can.
    #[error("too many responses")]
    TooManyResponses,
}

impl From<CoreRecoveryError> for RecoveryError {
    fn from(e: CoreRecoveryError) -> Self {
        match e {
            CoreRecoveryError::TooManyHolders { .. } => RecoveryError::TooManyHolders,
            CoreRecoveryError::Split(_) | CoreRecoveryError::DuplicateHolder { .. } => {
                RecoveryError::InvalidParameters
            }
            CoreRecoveryError::ShardCrypto(_) => RecoveryError::Encryption,
            CoreRecoveryError::Corrupt(_) => RecoveryError::Corrupt,
            CoreRecoveryError::TooManyResponses => RecoveryError::TooManyResponses,
            CoreRecoveryError::ShardIndexOutOfRange => RecoveryError::ShardIndexOutOfRange,
            // A holder can hold a shard for the wrong identity; surface that.
            CoreRecoveryError::AddressMismatch => RecoveryError::AddressMismatch,
            // The requester-side session reports "gather more" for a set that
            // does not yet rebuild the target.
            CoreRecoveryError::NeedMoreResponses => RecoveryError::NeedMoreResponses,
            // File I/O does not happen on this FFI surface; a bare Reconstruct
            // error only reaches here outside the session path.
            CoreRecoveryError::Reconstruct(_) | CoreRecoveryError::Io(_) => RecoveryError::Internal,
        }
    }
}

/// Non-secret metadata read off a distributable shard payload, for a holder's
/// receive flow.
pub struct ShardInfo {
    /// The `rrn1…` address of the identity this shard helps recover. The holder
    /// app files the payload under this key.
    pub original_address: String,
    /// The `rrn1…` address this shard is sealed to — the receiving holder can
    /// check it matches their own identity ("is this shard for me?").
    pub holder_address: String,
    /// `K` — how many holders must cooperate to reconstruct.
    pub threshold: u8,
    /// `N` — how many holders the secret was split across.
    pub total: u8,
}

/// FFI handle to a social-recovery package: `N` shards of the wallet secret,
/// each sealed to a holder, any `K` of which reconstruct the identity. The
/// package's secret material never crosses the boundary — only the per-holder
/// sealed shard payloads, read out one at a time via [`Self::shard_payload`].
pub struct RecoveryPackage {
    inner: CoreRecoveryPackage,
}

impl RecoveryPackage {
    /// Splits `wallet`'s secret into one sealed shard per entry in
    /// `holder_addresses`, requiring `threshold` (`K`) of the holders
    /// (`N = holder_addresses.len()`) to reconstruct. Each holder address is a
    /// bech32m `rrn1…` string; `K` must satisfy `2 <= K <= N <= 16`.
    pub fn create(
        wallet: Arc<WalletContents>,
        holder_addresses: Vec<String>,
        threshold: u8,
    ) -> Result<Self, RecoveryError> {
        let mut pubkeys = Vec::with_capacity(holder_addresses.len());
        for addr in &holder_addresses {
            let parsed: Address = addr
                .parse()
                .map_err(|_| RecoveryError::InvalidHolderAddress)?;
            pubkeys.push(*parsed.public_key());
        }
        Ok(Self {
            inner: CoreRecoveryPackage::create(&wallet.inner, &pubkeys, threshold)?,
        })
    }

    /// `K` — decrypted shards required to reconstruct.
    pub fn threshold(&self) -> u8 {
        self.inner.threshold
    }

    /// `N` — total shards / holders.
    pub fn total(&self) -> u8 {
        self.inner.total
    }

    /// The number of sealed shards (equals [`Self::total`]); the valid range of
    /// indices for [`Self::shard_payload`] is `0..shard_count`.
    pub fn shard_count(&self) -> u32 {
        self.inner.shards.len() as u32
    }

    /// The self-contained, distributable payload for the shard at `index`:
    /// canonical CBOR of `{original_address, threshold, total, sealed shard}`.
    ///
    /// The holder scans this (e.g. as a QR) and stores it; it carries the shard
    /// sealed to that holder plus the public metadata needed to route it and to
    /// later reconstruct. Only the addressed holder's secret key can open the
    /// sealed shard, so the payload is safe to move over an untrusted channel.
    pub fn shard_payload(&self, index: u32) -> Result<Vec<u8>, RecoveryError> {
        // Delegate to the core producer so the phone and the station emit
        // byte-identical payloads (the station's `recovery setup` calls the same
        // `RecoveryPackage::shard_payload`).
        self.inner
            .shard_payload(index as usize)
            .map_err(|_| RecoveryError::ShardIndexOutOfRange)
    }
}

/// Reads the non-secret metadata off a distributable shard payload (the bytes
/// from [`RecoveryPackage::shard_payload`]), for a holder's receive flow.
///
/// Does not — and cannot — decrypt the shard: it only reads the routing
/// metadata so the holder app can confirm the shard is addressed to it and
/// store the payload under the original address. `Corrupt` if the bytes are not
/// canonical CBOR or do not match the payload shape.
pub fn parse_shard_payload(payload: Vec<u8>) -> Result<ShardInfo, RecoveryError> {
    let parsed = core_parse_shard_payload(&payload)?;
    Ok(ShardInfo {
        original_address: parsed.original_address.to_string(),
        holder_address: parsed.shard.holder.to_string(),
        threshold: parsed.threshold,
        total: parsed.total,
    })
}

/// A holder's contribution to a recovery ceremony: turn the shard they hold into
/// a raw Shamir share re-sealed to the operator's ephemeral recovery key.
/// `stored_shard_payload` is the payload the holder received and
/// stored; `request_payload` is the operator's [`RecoveryRequest`] bytes.
///
/// The returned bytes are the sealed response for the operator to collect. The
/// raw share is never exposed in the clear — only the recovery secret opens it.
/// `Corrupt` on a malformed input; `AddressMismatch` if the held shard is for a
/// different identity than the request targets.
pub fn respond_to_recovery(
    wallet: Arc<WalletContents>,
    stored_shard_payload: Vec<u8>,
    request_payload: Vec<u8>,
) -> Result<Vec<u8>, RecoveryError> {
    let request = RecoveryRequest::from_bytes(&request_payload)?;
    Ok(ceremony::build_response(
        &stored_shard_payload,
        &wallet.inner.secret_key,
        &request,
    )?)
}

/// Reads which identity a recovery request targets, so a holder's app can show
/// what it is being asked to help recover before contributing a shard.
pub fn parse_recovery_request(
    request_payload: Vec<u8>,
) -> Result<RecoveryRequestInfo, RecoveryError> {
    let request = RecoveryRequest::from_bytes(&request_payload)?;
    Ok(RecoveryRequestInfo {
        target_address: request.target_address.to_string(),
        fingerprint: ceremony::fingerprint(&request),
    })
}

/// Non-secret description of a recovery request, for a holder's confirm screen.
pub struct RecoveryRequestInfo {
    /// The `rrn1…` address of the identity being recovered.
    pub target_address: String,
    /// The ceremony fingerprint (`XXXX-XXXX-XXXX-XXXX`, 80 bits over the whole
    /// request) the holder confirms against the requester's screen — all four
    /// groups, in person or read back by voice — before contributing a share
    /// (ADR-0016). Display it as given; never recompute it in the app.
    pub fingerprint: String,
}

/// The requester side of the reconstruction ceremony, on the device rebuilding
/// its *own* identity (a new phone). It holds the ephemeral recovery secret in
/// Rust, gathers holder responses, and reconstructs the wallet — the secret and
/// the rebuilt key never cross the FFI boundary; only the finished
/// [`WalletContents`] handle does, exactly like [`WalletContents::create_new`].
///
/// The `Mutex` gives the uniffi `&self` methods the interior mutability
/// `add_response` needs; contention is impossible in practice (the UI drives one
/// session on one thread), so the lock is only ever briefly held.
pub struct RecoverySession {
    inner: Mutex<CoreRecoverySession>,
}

impl RecoverySession {
    /// Begins a ceremony to recover `target_address`, minting a fresh ephemeral
    /// recovery keypair. `InvalidHolderAddress` if the address is malformed
    /// (reused as the generic "bad address" error on this surface).
    pub fn new(target_address: String) -> Result<Self, RecoveryError> {
        let target: Address = target_address
            .parse()
            .map_err(|_| RecoveryError::InvalidHolderAddress)?;
        Ok(Self {
            inner: Mutex::new(CoreRecoverySession::begin(target)),
        })
    }

    /// The request bytes to render as a `rrnrecover-req:<base64>` QR.
    pub fn request_payload(&self) -> Vec<u8> {
        self.inner
            .lock()
            .expect("recovery session lock")
            .request()
            .to_bytes()
    }

    /// The ceremony fingerprint (`XXXX-XXXX-XXXX-XXXX`) to display in large type
    /// so every holder can confirm, all four groups, that they are helping the
    /// same recovery (ADR-0016).
    pub fn fingerprint(&self) -> String {
        self.inner
            .lock()
            .expect("recovery session lock")
            .fingerprint()
    }

    /// Opens a scanned holder response and adds it to the set, returning the
    /// count gathered so far. `Corrupt` if the response is not for this ceremony;
    /// duplicate scans are ignored (the count does not advance).
    /// `TooManyResponses` if the session is full, as counted by
    /// [`max_recovery_responses`].
    pub fn add_response(&self, response_payload: Vec<u8>) -> Result<u32, RecoveryError> {
        let count = self
            .inner
            .lock()
            .expect("recovery session lock")
            .add_response(&response_payload)?;
        Ok(count as u32)
    }

    /// How many distinct responses have been gathered.
    pub fn responses(&self) -> u32 {
        self.inner
            .lock()
            .expect("recovery session lock")
            .responses() as u32
    }

    /// Attempts to reconstruct the wallet from the responses gathered so far.
    /// `NeedMoreResponses` when the shares on hand do not rebuild the target —
    /// scan another holder and retry; a wrong key is never returned.
    ///
    /// It searches on the calling thread.
    /// [`Self::reconstruct_with_unused`] does not.
    pub fn reconstruct(&self) -> Result<Arc<WalletContents>, RecoveryError> {
        let contents = self
            .inner
            .lock()
            .expect("recovery session lock")
            .reconstruct(now_secs())?;
        Ok(Arc::new(WalletContents { inner: contents }))
    }

    /// [`Self::reconstruct`] on a thread of its own, also naming the answers
    /// left out.
    ///
    /// It searches the answers held when it is first polled; one added after that
    /// takes no part. Dropping the future does not stop the search, which runs to
    /// its end and then wipes the copy it searched and any key it rebuilt.
    pub async fn reconstruct_with_unused(&self) -> Result<Reconstruction, RecoveryError> {
        let (answers, target) = {
            let session = self.inner.lock().expect("recovery session lock");
            (session.answers().clone(), *session.target())
        };
        let (done, result) = oneshot::channel();
        std::thread::spawn(move || {
            // Wrapped here, so the channel holds a pointer and never the key: the
            // channel's memory is freed without being wiped.
            let rebuilt = answers
                .reconstruct(&target, now_secs())
                .map(|(contents, unused)| Reconstruction {
                    wallet: Arc::new(WalletContents { inner: contents }),
                    unused_responses: unused.into_iter().map(|i| i as u32).collect(),
                });
            let _ = done.send(rebuilt);
        });
        Ok(result.await.map_err(|_| RecoveryError::Internal)??)
    }
}

/// A rebuilt wallet, and which answers it was rebuilt without.
pub struct Reconstruction {
    /// The recovered wallet.
    pub wallet: Arc<WalletContents>,
    /// The positions of the answers that took no part, counting from 0 in the
    /// order [`RecoverySession::add_response`] counted them: position `i` is the
    /// answer that took the count to `i + 1`. It does not say who is at fault. A
    /// piece from an older circle looks the same as a false one, and enough old
    /// pieces rebuild the same key, leaving the current ones out.
    pub unused_responses: Vec<u32>,
}

/// The most answers one [`RecoverySession`] holds.
pub fn max_recovery_responses() -> u32 {
    u32::from(MAX_SHARES)
}

/// Wall-clock Unix seconds for the recovered wallet's cosmetic `created_at`,
/// read at the FFI edge (the core takes it as an injected parameter).
fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A wallet handle plus `n` holder addresses (freshly generated identities).
    fn wallet_and_holder_addresses(n: usize) -> (Arc<WalletContents>, Vec<String>) {
        let wallet = Arc::new(WalletContents::create_new());
        let holders = (0..n)
            .map(|_| crate::Keypair::generate().public_key().to_address())
            .collect();
        (wallet, holders)
    }

    #[test]
    fn create_exposes_threshold_total_and_shard_count() {
        let (wallet, holders) = wallet_and_holder_addresses(5);
        let package = RecoveryPackage::create(wallet, holders, 3).expect("create");
        assert_eq!(package.threshold(), 3);
        assert_eq!(package.total(), 5);
        assert_eq!(package.shard_count(), 5);
    }

    #[test]
    fn shard_payload_parses_back_to_matching_metadata() {
        let (wallet, holders) = wallet_and_holder_addresses(5);
        let original_address = wallet.address();
        let package = RecoveryPackage::create(wallet, holders.clone(), 3).expect("create");

        for (i, holder_addr) in holders.iter().enumerate() {
            let payload = package.shard_payload(i as u32).expect("shard_payload");
            let info = parse_shard_payload(payload).expect("parse");
            assert_eq!(info.original_address, original_address);
            assert_eq!(info.holder_address, *holder_addr);
            assert_eq!(info.threshold, 3);
            assert_eq!(info.total, 5);
        }
    }

    #[test]
    fn respond_to_recovery_produces_an_openable_response() {
        use rrn_identity::address::Address as CoreAddress;
        use rrn_identity::recovery::ceremony::{open_response, RecoveryRequest};

        // A holder wallet whose secret we control, plus a throwaway second
        // holder to satisfy N=2 / K=2.
        let holder = Arc::new(WalletContents::create_new());
        let holder_addr = holder.address();
        let other = crate::Keypair::generate().public_key().to_address();

        let station = Arc::new(WalletContents::create_new());
        let station_addr = station.address();
        let package =
            RecoveryPackage::create(station, vec![holder_addr, other], 2).expect("create");
        let payload = package.shard_payload(0).expect("shard_payload");

        // The operator's ephemeral recovery key and request.
        let recovery = rrn_crypto::keypair::Keypair::generate();
        let request = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: station_addr.parse::<CoreAddress>().unwrap(),
        };
        let request_bytes = request.to_bytes();

        // The phone can read which identity it is being asked to recover.
        let info = parse_recovery_request(request_bytes.clone()).unwrap();
        assert_eq!(info.target_address, station_addr);

        // And produce a response the operator can open with the recovery secret.
        let response = respond_to_recovery(holder, payload, request_bytes).unwrap();
        assert!(!response.is_empty());
        assert!(open_response(&response, recovery.secret_key()).is_ok());
    }

    #[test]
    fn respond_to_recovery_rejects_a_shard_for_another_identity() {
        use rrn_identity::address::Address as CoreAddress;
        use rrn_identity::recovery::ceremony::RecoveryRequest;

        let holder = Arc::new(WalletContents::create_new());
        let other = crate::Keypair::generate().public_key().to_address();
        let station = Arc::new(WalletContents::create_new());
        let package =
            RecoveryPackage::create(station, vec![holder.address(), other], 2).expect("create");
        let payload = package.shard_payload(0).expect("shard_payload");

        let recovery = rrn_crypto::keypair::Keypair::generate();
        // Request targets a different identity than the shard is for.
        let stranger = crate::Keypair::generate().public_key().to_address();
        let request = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: stranger.parse::<CoreAddress>().unwrap(),
        };
        assert!(matches!(
            respond_to_recovery(holder, payload, request.to_bytes()),
            Err(RecoveryError::AddressMismatch)
        ));
    }

    #[test]
    fn shard_payload_index_out_of_range_is_rejected() {
        let (wallet, holders) = wallet_and_holder_addresses(3);
        let package = RecoveryPackage::create(wallet, holders, 2).expect("create");
        assert!(matches!(
            package.shard_payload(3),
            Err(RecoveryError::ShardIndexOutOfRange)
        ));
    }

    #[test]
    fn invalid_holder_address_is_rejected() {
        let wallet = Arc::new(WalletContents::create_new());
        assert!(matches!(
            RecoveryPackage::create(
                wallet,
                vec!["rrn1notavalidaddress".to_string(), "garbage".to_string()],
                2,
            ),
            Err(RecoveryError::InvalidHolderAddress)
        ));
    }

    #[test]
    fn threshold_below_two_is_invalid_parameters() {
        let (wallet, holders) = wallet_and_holder_addresses(5);
        assert!(matches!(
            RecoveryPackage::create(wallet, holders, 1),
            Err(RecoveryError::InvalidParameters)
        ));
    }

    #[test]
    fn too_many_holders_is_rejected() {
        let (wallet, holders) = wallet_and_holder_addresses(17);
        assert!(matches!(
            RecoveryPackage::create(wallet, holders, 3),
            Err(RecoveryError::TooManyHolders)
        ));
    }

    #[test]
    fn garbage_payload_is_corrupt() {
        assert!(matches!(
            parse_shard_payload(vec![0xff, 0x00, 0x13]),
            Err(RecoveryError::Corrupt)
        ));
    }
}
