//! The recovery *reconstruction* ceremony (ADR-0016).
//!
//! Arming ([`super::flow::RecoveryPackage::create`]) hands each holder a shard
//! sealed to them. Reconstruction is the reverse ritual, and this module is its
//! confidential transport:
//!
//! 1. The party rebuilding the identity generates a fresh ephemeral **recovery
//!    keypair** and publishes a [`RecoveryRequest`] — the recovery public key
//!    plus the address being recovered. This party is whoever holds the identity
//!    being recovered: a station operator rebuilding the *station's* key, or a
//!    member rebuilding *their own* key on a new phone or laptop
//!    ([`RecoverySession`]). The key is reconstructed on that party's own
//!    device; nothing ever hands a member's secret to the station (ADR-0006).
//! 2. Each holder's device turns their stored shard back into a raw Shamir share
//!    ([`build_response`]) and **re-seals it to the recovery public key**, so the
//!    raw share — which, with `K-1` others, *is* the secret — never travels in
//!    the clear.
//! 3. The requester opens each response with the ephemeral secret
//!    ([`open_response`]), gathers the shares ([`Answers`]) and, once enough of
//!    them are good, interpolates the key.
//!
//! The ephemeral keypair is per-ceremony and discarded afterwards; capturing a
//! set of response payloads without it reveals nothing.
//!
//! # Confirming the ceremony out-of-band
//!
//! A response is exactly as trustworthy as the person showing the request:
//! nothing in the wire format proves the requester is the identity's true owner.
//! [`fingerprint`] derives a human-comparable code from the whole request — the
//! ephemeral key and the target address. Every requester prints it (the member
//! wallet, the phone, station-key recovery, and the encrypted profile's unlock
//! console) and every holder's confirm screen shows it. A holder responds only
//! once the code on their screen equals the requester's, compared in person or
//! read back over a voice channel they already trust; two holders comparing
//! codes can also notice they were shown *different* ceremonies.

use dcbor::prelude::*;
use zeroize::Zeroize;

use rrn_crypto::keypair::{Keypair, PublicKey, SecretKey};

use crate::address::Address;
use crate::sealed::{self, SealedBox};
use crate::wallet::WalletContents;

use super::encryption::decrypt_shard;
use super::flow::{find_wallet, parse_shard_payload, RecoveryError};
use super::shamir::{RawShard, ShardIndex, MAX_SHARES};

/// blake3 domain separator for the ceremony [`fingerprint`], distinct from every
/// other blake3 use so the code can never collide with another short hash. The
/// `.v2` suffix keeps it disjoint from the earlier 40-bit key-only code.
pub const FINGERPRINT_TAG: &[u8] = b"rrn.ceremony.fingerprint.v2";

/// Characters in a ceremony [`fingerprint`]: 16 × 5 = 80 bits of the digest.
const FINGERPRINT_CHARS: usize = 16;

/// Characters per hyphen-separated group: `XXXX-XXXX-XXXX-XXXX`.
const FINGERPRINT_GROUP: usize = 4;

/// The ceremony fingerprint every requester and every holder shows:
/// `blake3(FINGERPRINT_TAG ‖ request.to_bytes())`, its first 80 bits rendered
/// in Crockford base32 as `XXXX-XXXX-XXXX-XXXX` ([`crate::human_code`]).
///
/// It hashes the request's canonical encoding, so it commits to every field —
/// the ephemeral key *and* the target address: a forged ceremony (a different
/// key, or the same key aimed at a different identity) shows a different code.
/// A holder decodes the request (which enforces canonical form) and re-encodes
/// it, so both sides hash the same bytes. Matching a genuine code with a fresh
/// ephemeral key is a ~2^80 search. It is not a secret and does not prove the
/// requester owns the identity; it proves holder and requester see the same
/// request. This is the only fingerprint algorithm: the encrypted profile's
/// unlock console uses it too (`docs/spec/vmk-boot-ceremony.md`).
pub fn fingerprint(request: &RecoveryRequest) -> String {
    let mut hasher = rrn_crypto::hash::Hasher::new();
    hasher.update(FINGERPRINT_TAG);
    hasher.update(&request.to_bytes());
    crate::human_code::render(
        &hasher.finalize().to_bytes(),
        FINGERPRINT_CHARS,
        FINGERPRINT_GROUP,
    )
}

/// blake3 KDF domain separator for sealing a raw shard to the recovery key.
/// Distinct from the holder-sealing and generic-seal contexts so a response box
/// can never be opened — or mistaken — as another kind of sealed object.
const RESPONSE_SEAL_CONTEXT: &str = "rrn/recovery/response/v1";

/// Length of a serialized raw shard: one index byte plus 32 data bytes.
const RAW_SHARD_LEN: usize = 1 + 32;

/// A published request to reconstruct an identity: the ephemeral recovery public
/// key holders seal their shares to, and the address being recovered (so a
/// holder's device can select the right stored shard and refuse a mismatch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRequest {
    /// The ephemeral public key to seal responses to.
    pub recovery_pubkey: PublicKey,
    /// The identity being recovered.
    pub target_address: Address,
}

impl RecoveryRequest {
    /// Serializes to canonical CBOR.
    pub fn to_bytes(&self) -> Vec<u8> {
        rrn_crypto::serialize::to_canonical_bytes(self.clone())
    }

    /// Parses from canonical CBOR.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryError> {
        rrn_crypto::serialize::from_canonical_bytes(bytes)
            .map_err(|e| RecoveryError::Corrupt(e.to_string()))
    }
}

impl From<RecoveryRequest> for CBOR {
    fn from(r: RecoveryRequest) -> Self {
        let mut m = Map::new();
        m.insert("rk", CBOR::to_byte_string(r.recovery_pubkey.to_bytes()));
        m.insert("addr", r.target_address);
        m.into()
    }
}

impl TryFrom<CBOR> for RecoveryRequest {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> core::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let rk: [u8; 32] = map
            .extract::<&str, CBOR>("rk")?
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(Self {
            recovery_pubkey: PublicKey::from_bytes(rk).map_err(|_| dcbor::Error::WrongType)?,
            target_address: map.extract::<&str, Address>("addr")?,
        })
    }
}

/// A holder's contribution: decrypt the shard they hold and re-seal the raw
/// share to the request's recovery key. `stored_shard_payload` is the
/// distributable payload the holder received and stored
/// ([`super::flow::RecoveryPackage::shard_payload`]).
///
/// Rejects a shard whose original address does not match the request, so a
/// holder cannot be tricked into contributing a share for a different identity.
/// The returned bytes are the sealed response to hand back to the operator.
pub fn build_response(
    stored_shard_payload: &[u8],
    holder_secret: &SecretKey,
    request: &RecoveryRequest,
) -> Result<Vec<u8>, RecoveryError> {
    let parsed = parse_shard_payload(stored_shard_payload)?;
    if parsed.original_address != request.target_address {
        return Err(RecoveryError::AddressMismatch);
    }

    let raw = decrypt_shard(&parsed.shard, holder_secret)
        .map_err(|_| RecoveryError::Corrupt("could not decrypt held shard".into()))?;

    let mut plaintext = [0u8; RAW_SHARD_LEN];
    plaintext[0] = raw.index.0;
    plaintext[1..].copy_from_slice(&raw.data);
    let sealed = sealed::seal(&request.recovery_pubkey, &plaintext, RESPONSE_SEAL_CONTEXT)
        .map_err(|e| RecoveryError::Corrupt(format!("seal response: {e}")));
    plaintext.zeroize();
    Ok(sealed?.to_bytes())
}

/// Opens a sealed response with the ceremony's ephemeral recovery secret,
/// recovering the holder's raw Shamir share.
pub fn open_response(
    response: &[u8],
    recovery_secret: &SecretKey,
) -> Result<RawShard, RecoveryError> {
    let sealed = SealedBox::from_bytes(response)
        .map_err(|e| RecoveryError::Corrupt(format!("response framing: {e}")))?;
    let mut plaintext = sealed::open(&sealed, recovery_secret, RESPONSE_SEAL_CONTEXT)
        .map_err(|_| RecoveryError::Corrupt("could not open response".into()))?;
    if plaintext.len() != RAW_SHARD_LEN {
        plaintext.zeroize();
        return Err(RecoveryError::Corrupt("response wrong length".into()));
    }
    let index = ShardIndex(plaintext[0]);
    let mut data = [0u8; 32];
    data.copy_from_slice(&plaintext[1..]);
    plaintext.zeroize();
    Ok(RawShard { index, data })
}

/// The raw shares gathered in one ceremony, some of which may be wrong: a
/// holder's piece from an earlier split, or a forgery sealed to the public
/// recovery key. Each share is wiped when it drops.
pub struct Answers(Vec<RawShard>);

impl Clone for Answers {
    fn clone(&self) -> Self {
        let mut copy = Self::default();
        copy.0.extend_from_slice(&self.0);
        copy
    }
}

impl Default for Answers {
    fn default() -> Self {
        // Pre-sized to the cap so growth never reallocates and frees an
        // un-zeroized buffer holding a share (defence in depth).
        Self(Vec::with_capacity(usize::from(MAX_SHARES)))
    }
}

impl Answers {
    /// Keeps `share` and returns the number now held.
    ///
    /// An exact repeat is not counted twice. Two different shares with the same
    /// number are both kept, so a wrong one cannot shut out the holder it
    /// imitates. A number outside `1..=MAX_SHARES` is
    /// [`RecoveryError::Corrupt`] (no split produces it, and `0` is the secret
    /// itself); a new share past `MAX_SHARES` held is
    /// [`RecoveryError::TooManyResponses`].
    pub fn add(&mut self, share: RawShard) -> Result<usize, RecoveryError> {
        if !(1..=MAX_SHARES).contains(&share.index.0) {
            return Err(RecoveryError::Corrupt(
                "response piece number out of range".into(),
            ));
        }
        if !self.0.contains(&share) {
            if self.0.len() == usize::from(MAX_SHARES) {
                return Err(RecoveryError::TooManyResponses);
            }
            self.0.push(share);
        }
        Ok(self.0.len())
    }

    /// Rebuilds the wallet for `target` from whichever shares fit, and returns
    /// with it the positions, in the order held, of those left out.
    ///
    /// Returns [`RecoveryError::NeedMoreResponses`] when no subset rebuilds
    /// `target`, so a caller never mistakes an under-threshold reconstruction
    /// for success. `created_at` is stamped with `now`.
    pub fn reconstruct(
        &self,
        target: &Address,
        now: i64,
    ) -> Result<(WalletContents, Vec<usize>), RecoveryError> {
        match find_wallet(&self.0, target, now) {
            Err(RecoveryError::AddressMismatch) | Err(RecoveryError::Reconstruct(_)) => {
                Err(RecoveryError::NeedMoreResponses)
            }
            other => other,
        }
    }
}

/// The requester side of the reconstruction ceremony, run on the device
/// rebuilding an identity: it owns the ephemeral recovery keypair, publishes the
/// [`RecoveryRequest`], gathers holders' responses, and interpolates the key —
/// all in memory, on that device.
///
/// This is the same ceremony the station runs to rebuild its own key; a member
/// recovering their own key runs it on their new phone or laptop, so the secret
/// is reconstructed where it belongs and never reaches the station (ADR-0006,
/// ADR-0016).
///
/// The requester does not know the original threshold `K` (the recovery
/// configuration died with the lost device), so it takes a "try with what you
/// have" stance: [`reconstruct`](Self::reconstruct) searches the responses
/// gathered so far and reports [`RecoveryError::NeedMoreResponses`] — never a
/// wrong key — when no set of them rebuilds the target address. The address
/// check is the correctness oracle: too few or wrong shares reconstruct a
/// *different* key, which is caught, not returned.
///
/// The ephemeral secret and every gathered raw share are sensitive and are
/// zeroized when the session is dropped.
pub struct RecoverySession {
    recovery: Keypair,
    target: Address,
    answers: Answers,
}

impl RecoverySession {
    /// Begins a ceremony to recover `target`, minting a fresh ephemeral recovery
    /// keypair for holders to seal their shares to.
    pub fn begin(target: Address) -> Self {
        Self {
            recovery: Keypair::generate(),
            target,
            answers: Answers::default(),
        }
    }

    /// The identity this ceremony reconstructs.
    pub fn target(&self) -> &Address {
        &self.target
    }

    /// The request to publish to holders (render as a `rrnrecover-req:` QR).
    pub fn request(&self) -> RecoveryRequest {
        RecoveryRequest {
            recovery_pubkey: self.recovery.public_key(),
            target_address: self.target,
        }
    }

    /// The ceremony [`fingerprint`] for this session — the code the requester
    /// shows and holders confirm out-of-band.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.request())
    }

    /// Opens a holder's sealed `rrnrecover-resp:` response with the ephemeral
    /// secret and adds the raw share to the set gathered so far, returning the
    /// number now held, as [`Answers::add`] counts it.
    ///
    /// A response sealed to a *different* ceremony's key cannot be opened and is
    /// rejected as [`RecoveryError::Corrupt`].
    ///
    /// It cannot tell a genuine share from garbage sealed to the (public)
    /// recovery key by someone who saw the request: such a response opens fine
    /// and is held, and [`reconstruct`](Self::reconstruct) leaves it out. If
    /// forgeries fill the cap before enough holders answer, the remedy is a
    /// fresh ceremony (a new [`begin`](Self::begin), hence a new ephemeral key).
    /// See the threat model.
    pub fn add_response(&mut self, response: &[u8]) -> Result<usize, RecoveryError> {
        let share = open_response(response, self.recovery.secret_key())?;
        self.answers.add(share)
    }

    /// The shares gathered so far.
    pub fn answers(&self) -> &Answers {
        &self.answers
    }

    /// How many distinct responses have been gathered so far.
    pub fn responses(&self) -> usize {
        self.answers.0.len()
    }

    /// Attempts to reconstruct the wallet from the responses gathered so far,
    /// stamping the recovered wallet's `created_at` with `now`. See
    /// [`Answers::reconstruct`].
    pub fn reconstruct(&self, now: i64) -> Result<WalletContents, RecoveryError> {
        self.reconstruct_with_unused(now)
            .map(|(wallet, _unused)| wallet)
    }

    /// [`reconstruct`](Self::reconstruct), also returning the positions (from 0,
    /// in the order the responses were counted) of those left out.
    pub fn reconstruct_with_unused(
        &self,
        now: i64,
    ) -> Result<(WalletContents, Vec<usize>), RecoveryError> {
        self.answers.reconstruct(&self.target, now)
    }
}

impl Drop for RecoverySession {
    fn drop(&mut self) {
        // The ephemeral keypair's secret zeroizes via its own `Drop`; wipe the
        // gathered shares explicitly (they also zeroize on their own `Drop`, but
        // this makes the intent local and total).
        for shard in &mut self.answers.0 {
            shard.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::flow::{reconstruct_wallet_for_address, RecoveryPackage};

    #[test]
    fn ceremony_reconstructs_the_original_wallet() {
        // Arm: split a wallet across 3 holders, 2-of-3.
        let wallet = WalletContents::create_new();
        let target = wallet.address;
        let holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let holder_pubs: Vec<_> = holders.iter().map(|k| k.public_key()).collect();
        let package = RecoveryPackage::create(&wallet, &holder_pubs, 2).unwrap();
        let payloads: Vec<Vec<u8>> = (0..3).map(|i| package.shard_payload(i).unwrap()).collect();

        // Ceremony: operator's ephemeral recovery keypair + request.
        let recovery = Keypair::generate();
        let request = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: target,
        };

        // Two holders respond, sealing their raw shares to the recovery key.
        let resp0 = build_response(&payloads[0], holders[0].secret_key(), &request).unwrap();
        let resp2 = build_response(&payloads[2], holders[2].secret_key(), &request).unwrap();

        // Operator opens the responses and reconstructs.
        let s0 = open_response(&resp0, recovery.secret_key()).unwrap();
        let s2 = open_response(&resp2, recovery.secret_key()).unwrap();
        let recovered = reconstruct_wallet_for_address(&[s0, s2], &target).unwrap();
        assert_eq!(recovered.address, target);
        assert_eq!(
            recovered.secret_key.to_bytes(),
            wallet.secret_key.to_bytes(),
            "recovered the exact key"
        );
    }

    #[test]
    fn request_round_trips() {
        let recovery = Keypair::generate();
        let target = WalletContents::create_new().address;
        let req = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: target,
        };
        let back = RecoveryRequest::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn response_for_wrong_identity_is_rejected() {
        let wallet = WalletContents::create_new();
        let holder = Keypair::generate();
        let h2 = Keypair::generate();
        let package =
            RecoveryPackage::create(&wallet, &[holder.public_key(), h2.public_key()], 2).unwrap();
        let payload = package.shard_payload(0).unwrap();

        let recovery = Keypair::generate();
        // Request targets a *different* identity.
        let other = WalletContents::create_new().address;
        let request = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: other,
        };
        assert!(matches!(
            build_response(&payload, holder.secret_key(), &request),
            Err(RecoveryError::AddressMismatch)
        ));
    }

    #[test]
    fn wrong_recovery_secret_cannot_open_response() {
        let wallet = WalletContents::create_new();
        let target = wallet.address;
        let h0 = Keypair::generate();
        let h1 = Keypair::generate();
        let package =
            RecoveryPackage::create(&wallet, &[h0.public_key(), h1.public_key()], 2).unwrap();
        let payload = package.shard_payload(0).unwrap();
        let recovery = Keypair::generate();
        let request = RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: target,
        };
        let resp = build_response(&payload, h0.secret_key(), &request).unwrap();
        let attacker = Keypair::generate();
        assert!(open_response(&resp, attacker.secret_key()).is_err());
    }

    // --- fingerprint --------------------------------------------------------

    fn request_for(recovery: &Keypair, target: Address) -> RecoveryRequest {
        RecoveryRequest {
            recovery_pubkey: recovery.public_key(),
            target_address: target,
        }
    }

    #[test]
    fn fingerprint_is_80_bits_crockford_4x4() {
        let recovery = Keypair::generate();
        let target = WalletContents::create_new().address;
        let req = request_for(&recovery, target);
        let fp = fingerprint(&req);

        // Stable across calls, and the documented `XXXX-XXXX-XXXX-XXXX` shape:
        // 16 Crockford characters (80 bits), hyphens after every fourth.
        assert_eq!(fp, fingerprint(&req));
        assert_eq!(fp.len(), 19, "unexpected fingerprint shape: {fp}");
        for (i, b) in fp.bytes().enumerate() {
            if i % 5 == 4 {
                assert_eq!(b, b'-', "unexpected fingerprint shape: {fp}");
            } else {
                assert!(
                    crate::human_code::ALPHABET.contains(&b),
                    "non-Crockford character in {fp}"
                );
            }
        }
        // A typed-back copy normalizes to the same characters.
        assert_eq!(
            crate::human_code::normalize(&fp.to_lowercase()),
            fp.replace('-', "")
        );
    }

    #[test]
    fn fingerprint_binds_the_target_address() {
        // The same ephemeral key aimed at a different identity is a different
        // ceremony, and must show a different code.
        let recovery = Keypair::generate();
        let a = WalletContents::create_new().address;
        let b = WalletContents::create_new().address;
        assert_ne!(
            fingerprint(&request_for(&recovery, a)),
            fingerprint(&request_for(&recovery, b))
        );
    }

    #[test]
    fn fingerprint_hashes_the_canonical_request_under_the_tag() {
        let req = request_for(&Keypair::generate(), WalletContents::create_new().address);
        let mut input = FINGERPRINT_TAG.to_vec();
        input.extend_from_slice(&req.to_bytes());
        let digest = rrn_crypto::hash::Hash::of(&input).to_bytes();
        assert_eq!(fingerprint(&req), crate::human_code::render(&digest, 16, 4));
        // A holder re-decoding the request bytes reaches the same code.
        let decoded = RecoveryRequest::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(fingerprint(&decoded), fingerprint(&req));
    }

    #[test]
    fn fingerprint_differs_per_ephemeral_key() {
        let target = WalletContents::create_new().address;
        let a = fingerprint(&request_for(&Keypair::generate(), target));
        let b = fingerprint(&request_for(&Keypair::generate(), target));
        assert_ne!(a, b, "distinct ephemeral keys must give distinct codes");
    }

    // --- RecoverySession ----------------------------------------------------

    /// Split `wallet` across `n` holders K-of-N and return the holders plus the
    /// distributable shard payloads.
    fn armed(wallet: &WalletContents, n: usize, k: u8) -> (Vec<Keypair>, Vec<Vec<u8>>) {
        let holders: Vec<Keypair> = (0..n).map(|_| Keypair::generate()).collect();
        let pubs: Vec<_> = holders.iter().map(|h| h.public_key()).collect();
        let package = RecoveryPackage::create(wallet, &pubs, k).unwrap();
        let payloads = (0..n).map(|i| package.shard_payload(i).unwrap()).collect();
        (holders, payloads)
    }

    #[test]
    fn session_reconstructs_the_original_identity() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 5, 3);

        let mut session = RecoverySession::begin(wallet.address);
        // The session's fingerprint matches the request it publishes.
        assert_eq!(session.fingerprint(), fingerprint(&session.request()));

        let request = session.request();
        for i in [0usize, 2, 4] {
            let resp = build_response(&payloads[i], holders[i].secret_key(), &request).unwrap();
            session.add_response(&resp).unwrap();
        }
        assert_eq!(session.responses(), 3);

        let recovered = session.reconstruct(1_700_000_000).unwrap();
        assert_eq!(recovered.address, wallet.address);
        assert_eq!(
            recovered.secret_key.to_bytes(),
            wallet.secret_key.to_bytes(),
            "recovered the exact key"
        );
        assert_eq!(
            recovered.created_at, 1_700_000_000,
            "created_at is injected"
        );
    }

    #[test]
    fn session_below_threshold_needs_more() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 3);
        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        for i in [0usize, 1] {
            let resp = build_response(&payloads[i], holders[i].secret_key(), &request).unwrap();
            session.add_response(&resp).unwrap();
        }
        assert!(matches!(
            session.reconstruct(0),
            Err(RecoveryError::NeedMoreResponses)
        ));
    }

    #[test]
    fn session_single_response_needs_more_not_error_type() {
        // One response leaves interpolation with too few shares; the session
        // reports NeedMoreResponses, not a raw InsufficientShards.
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        let resp = build_response(&payloads[0], holders[0].secret_key(), &request).unwrap();
        session.add_response(&resp).unwrap();
        assert!(matches!(
            session.reconstruct(0),
            Err(RecoveryError::NeedMoreResponses)
        ));
    }

    /// Seals `plaintext` (`index ‖ 32 data bytes`) to `session`'s own recovery
    /// key, so `add_response` will open it — the shape a party who saw the public
    /// request could forge.
    fn forge_response(session: &RecoverySession, index: u8, data: [u8; 32]) -> Vec<u8> {
        let mut plaintext = [0u8; RAW_SHARD_LEN];
        plaintext[0] = index;
        plaintext[1..].copy_from_slice(&data);
        sealed::seal(
            &session.request().recovery_pubkey,
            &plaintext,
            RESPONSE_SEAL_CONTEXT,
        )
        .unwrap()
        .to_bytes()
    }

    #[test]
    fn session_never_returns_a_wrong_key_from_mixed_circles() {
        // The *same* identity split across two independent circles (as after a
        // re-arm). Both circles' shards carry this identity's address, so
        // `build_response` accepts either against this ceremony — but they lie on
        // different polynomials, so mixing them interpolates to a *different* key.
        // The address check catches it: NeedMoreResponses, never a bogus success.
        let wallet = WalletContents::create_new();
        let (holders_a, payloads_a) = armed(&wallet, 3, 2);
        let (holders_b, payloads_b) = armed(&wallet, 3, 2);

        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        let a0 = build_response(&payloads_a[0], holders_a[0].secret_key(), &request).unwrap();
        let b1 = build_response(&payloads_b[1], holders_b[1].secret_key(), &request).unwrap();
        session.add_response(&a0).unwrap();
        session.add_response(&b1).unwrap(); // distinct indices (1 and 2), both open
        assert_eq!(session.responses(), 2);
        assert!(matches!(
            session.reconstruct(0),
            Err(RecoveryError::NeedMoreResponses)
        ));

        // Two shares from the *same* circle then rebuild the key (control).
        let mut good = RecoverySession::begin(wallet.address);
        let req2 = good.request();
        for i in [0usize, 1] {
            let r = build_response(&payloads_a[i], holders_a[i].secret_key(), &req2).unwrap();
            good.add_response(&r).unwrap();
        }
        assert_eq!(good.reconstruct(0).unwrap().address, wallet.address);
    }

    #[test]
    fn session_holds_a_forged_response_and_leaves_it_out() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        for i in [0usize, 1] {
            let r = build_response(&payloads[i], holders[i].secret_key(), &request).unwrap();
            session.add_response(&r).unwrap();
        }
        let forged = forge_response(&session, 9, [0xAB; 32]);
        assert_eq!(session.add_response(&forged).unwrap(), 3);
        let (recovered, unused) = session.reconstruct_with_unused(0).unwrap();
        assert_eq!(recovered.address, wallet.address);
        assert_eq!(unused, [2]);
    }

    #[test]
    fn session_rejects_a_forbidden_zero_index_response() {
        // A share at index 0 is the secret itself and can never be a legitimate
        // share; a forged one is rejected at add time so it cannot make later
        // interpolation singular (a permanent poison).
        let wallet = WalletContents::create_new();
        let session = {
            let mut s = RecoverySession::begin(wallet.address);
            let forged = forge_response(&s, 0, [0x11; 32]);
            assert!(matches!(
                s.add_response(&forged),
                Err(RecoveryError::Corrupt(_))
            ));
            s
        };
        assert_eq!(session.responses(), 0);
    }

    #[test]
    fn session_rejects_a_response_from_a_different_session() {
        // A response sealed to another ceremony's ephemeral key cannot be opened
        // by this session — surfaced as Corrupt, never silently dropped as a
        // wrong key.
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);

        let mut session = RecoverySession::begin(wallet.address);
        let other_session = RecoverySession::begin(wallet.address);
        let foreign = build_response(
            &payloads[0],
            holders[0].secret_key(),
            &other_session.request(),
        )
        .unwrap();
        assert!(matches!(
            session.add_response(&foreign),
            Err(RecoveryError::Corrupt(_))
        ));
        assert_eq!(session.responses(), 0);
    }

    #[test]
    fn session_deduplicates_repeated_responses() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        let resp = build_response(&payloads[0], holders[0].secret_key(), &request).unwrap();
        assert_eq!(session.add_response(&resp).unwrap(), 1);
        // The same holder's response again does not inflate the count.
        assert_eq!(session.add_response(&resp).unwrap(), 1);
        assert_eq!(session.responses(), 1);
    }

    #[test]
    fn session_zeroize_path_wipes_gathered_shares() {
        // The load-bearing zeroize guarantees (SecretKey `ZeroizeOnDrop`, RawShard
        // `Drop`) are unit-tested in their own modules; here we verify the session
        // opts in by exercising the same wipe its `Drop` runs — the gathered share
        // data is zeroed. (We assert on the live value before deallocation; reading
        // freed memory would be UB.)
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        let request = session.request();
        let resp = build_response(&payloads[0], holders[0].secret_key(), &request).unwrap();
        session.add_response(&resp).unwrap();
        assert_ne!(
            session.answers.0[0].data, [0u8; 32],
            "a real share is non-zero"
        );

        for shard in &mut session.answers.0 {
            shard.zeroize();
        }
        assert_eq!(
            session.answers.0[0].data, [0u8; 32],
            "the session's wipe zeroes the share data"
        );
    }

    /// One holder's sealed answer for `session`.
    fn answer(session: &RecoverySession, holder: &Keypair, payload: &[u8]) -> Vec<u8> {
        build_response(payload, holder.secret_key(), &session.request()).unwrap()
    }

    #[test]
    fn a_wrong_answer_does_not_block_enough_honest_ones() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        for number in [9, 1] {
            let mut session = RecoverySession::begin(wallet.address);
            let forged = forge_response(&session, number, [0xAB; 32]);
            session.add_response(&forged).unwrap();
            for i in [0usize, 1] {
                let r = answer(&session, &holders[i], &payloads[i]);
                session.add_response(&r).unwrap();
            }
            assert_eq!(session.responses(), 3, "number {number}");
            let (recovered, unused) = session
                .reconstruct_with_unused(0)
                .expect("two honest holders");
            assert_eq!(
                recovered.secret_key.to_bytes(),
                wallet.secret_key.to_bytes()
            );
            assert_eq!(unused, [0], "number {number}");
        }
    }

    #[test]
    fn a_holders_old_piece_does_not_block_recovery() {
        let wallet = WalletContents::create_new();
        let (old_holders, old_payloads) = armed(&wallet, 3, 2);
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        let stale = answer(&session, &old_holders[0], &old_payloads[0]);
        session.add_response(&stale).unwrap();
        for i in [0usize, 2] {
            let r = answer(&session, &holders[i], &payloads[i]);
            session.add_response(&r).unwrap();
        }
        assert_eq!(session.reconstruct(0).unwrap().address, wallet.address);
    }

    #[test]
    fn two_honest_holders_are_found_among_fourteen_forgeries() {
        let wallet = WalletContents::create_new();
        let (holders, payloads) = armed(&wallet, 3, 2);
        let mut session = RecoverySession::begin(wallet.address);
        for number in 3..=MAX_SHARES {
            // Unrelated bytes: patterned forgeries can cancel one another out.
            let data = rrn_crypto::hash::Hash::of(&[number]).to_bytes();
            let forged = forge_response(&session, number, data);
            session.add_response(&forged).unwrap();
        }
        for i in [0usize, 1] {
            let r = answer(&session, &holders[i], &payloads[i]);
            session.add_response(&r).unwrap();
        }
        let (recovered, unused) = session.reconstruct_with_unused(0).unwrap();
        assert_eq!(recovered.address, wallet.address);
        assert_eq!(unused, (0..14).collect::<Vec<_>>());
    }

    #[test]
    fn a_piece_numbered_above_the_split_cap_is_refused() {
        let mut session = RecoverySession::begin(WalletContents::create_new().address);
        let forged = forge_response(&session, MAX_SHARES + 1, [0x11; 32]);
        assert!(matches!(
            session.add_response(&forged),
            Err(RecoveryError::Corrupt(_))
        ));
        assert_eq!(session.responses(), 0);
    }

    #[test]
    fn a_copy_of_the_answers_has_room_for_the_cap_without_moving() {
        let mut answers = Answers::default();
        answers
            .add(RawShard {
                index: ShardIndex(1),
                data: [0x11; 32],
            })
            .unwrap();
        let copy = answers.clone();
        assert_eq!(copy.0, answers.0);
        assert!(copy.0.capacity() >= usize::from(MAX_SHARES));
    }

    #[test]
    fn no_more_than_sixteen_answers_are_held() {
        let mut session = RecoverySession::begin(WalletContents::create_new().address);
        for i in 0..MAX_SHARES {
            let forged = forge_response(&session, 1, [i; 32]);
            session.add_response(&forged).unwrap();
        }
        let extra = forge_response(&session, 2, [0xEE; 32]);
        assert!(session.add_response(&extra).is_err());
        assert_eq!(session.responses(), usize::from(MAX_SHARES));
    }
}
