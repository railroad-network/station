//! A delivery and its answer that only their reader can open (ADR-0047,
//! `docs/spec/sealed-delivery.md`).
//!
//! A [`SealedDelivery`] is a [`Bundle`] sealed to one recipient, normally the
//! station. A [`SealedAnswer`] is that station's signed receipt sealed to the
//! member who wrote the bundle. Both use the sealed box of
//! [`rrn_identity::sealed`], each under its own context.
//!
//! ```text
//! delivery = 01 ‖ box( bundle ‖ 80 ‖ 00… )
//! answer   = 01 ‖ delivery id ‖ box( signed receipt ‖ 80 ‖ 00… )
//! ```
//!
//! The box says nothing of who sealed it. A delivery's entries carry their own
//! signatures, and an answer's receipt carries the station's, which is the one
//! signature an answer has: whoever only carries it cannot check it.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, SecretKey};
use rrn_identity::sealed::{self, SealError, SealedBox};

use crate::bundle::{Bundle, MAX_BUNDLE_BYTES};
use crate::framing::HEADER_LEN;
use crate::receipt::{self, SignedReceipt};

/// The first byte of a sealed delivery.
pub const DELIVERY_VERSION: u8 = 1;
/// The first byte of a sealed answer.
pub const ANSWER_VERSION: u8 = 1;

/// The sealed-box context of a delivery.
pub const DELIVERY_CONTEXT: &str = "railroad-network sealed delivery v1 \
    x25519-ecdh blake3-derive-key xchacha20poly1305";
/// The sealed-box context of an answer.
pub const ANSWER_CONTEXT: &str = "railroad-network sealed answer v1 \
    x25519-ecdh blake3-derive-key xchacha20poly1305";

/// A sealed delivery's whole length is a multiple of this. It divides the 720
/// bytes one paper code carries.
pub const DELIVERY_PAD_BYTES: usize = 240;

/// What the sealed box adds: an ephemeral key, a nonce and a tag.
const BOX_BYTES: usize = 32 + 24 + 16;
/// A delivery around its content: the version byte and the box.
const DELIVERY_OVERHEAD: usize = 1 + BOX_BYTES;
/// An answer around its content: the version byte, the delivery id and the box.
const ANSWER_OVERHEAD: usize = 1 + 32 + BOX_BYTES;

/// An answer's content is filled up to what one 480-byte radio frame holds
/// after its header and the payload-kind byte, so that the length of a short
/// answer says nothing of what the station decided.
const ANSWER_FILL_BYTES: usize = 480 - HEADER_LEN - 1 - ANSWER_OVERHEAD;
/// A longer answer's content grows in steps of this.
const ANSWER_STEP_BYTES: usize = 96;

/// The largest sealed delivery read: one holding the largest bundle.
pub const MAX_DELIVERY_BYTES: usize =
    (DELIVERY_OVERHEAD + MAX_BUNDLE_BYTES + 1).next_multiple_of(DELIVERY_PAD_BYTES);
/// The largest sealed answer read. A receipt for a full bundle is under this.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Why bytes are not a sealed delivery or answer this key can read.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    /// A CBOR map: a bundle or receipt that was never sealed.
    #[error("not sealed")]
    NotSealed,
    /// The first byte names a version this code does not read.
    #[error("unknown sealed version {0}")]
    UnknownVersion(u8),
    /// Refused by size, before anything is decrypted.
    #[error("{found} bytes, over the {max}-byte cap")]
    TooLarge {
        /// The length seen.
        found: usize,
        /// The cap.
        max: usize,
    },
    /// Too short to hold a box.
    #[error("too short to be sealed")]
    TooShort,
    /// The box does not open: it was sealed to another key or for another
    /// purpose, or it was altered.
    #[error("cannot be opened with this key")]
    NotForThisKey,
    /// It opens, but its content is not padded as sealed content is.
    #[error("sealed content is not padded")]
    BadPadding,
    /// The content is not a bundle its reader takes.
    #[error("sealed bundle: {0}")]
    Bundle(crate::Error),
    /// A delivery with no entries has nobody to answer.
    #[error("a delivery carries no entries")]
    NoEntries,
    /// An answer has one reader, so a delivery has one author.
    #[error("a delivery carries entries of more than one author")]
    ManyAuthors,
    /// The content is not a signed receipt in its canonical form.
    #[error("sealed receipt: {0}")]
    Receipt(crate::Error),
    /// The receipt is not signed by, or does not name, the expected station.
    #[error("the receipt is not signed by this station")]
    NotFromStation,
    /// The box could not be built for this recipient.
    #[error(transparent)]
    Seal(#[from] SealError),
}

/// A bundle only its recipient can open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDelivery(Vec<u8>);

/// What a [`SealedDelivery`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedDelivery {
    /// The sealed bundle. Its signatures are not yet checked.
    pub bundle: Bundle,
    /// The one key every entry says it is signed by, and so the key an answer
    /// is sealed to.
    pub author: PublicKey,
}

impl SealedDelivery {
    /// Seals `bundle` to `recipient`. Refuses a bundle its reader would refuse.
    pub fn seal(bundle: &Bundle, recipient: &PublicKey) -> Result<Self, DeliveryError> {
        let encoded = bundle.encode();
        Bundle::decode(&encoded).map_err(DeliveryError::Bundle)?;
        sole_author(bundle)?;
        let content_len = (DELIVERY_OVERHEAD + encoded.len() + 1)
            .next_multiple_of(DELIVERY_PAD_BYTES)
            - DELIVERY_OVERHEAD;
        let boxed = sealed::seal(recipient, &pad(encoded, content_len), DELIVERY_CONTEXT)?;
        let mut bytes = vec![DELIVERY_VERSION];
        bytes.extend_from_slice(&boxed.to_bytes());
        Ok(Self(bytes))
    }

    /// Takes carried bytes, checking their size and version but not yet opening
    /// them.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, DeliveryError> {
        check_shape(
            &bytes,
            DELIVERY_VERSION,
            DELIVERY_OVERHEAD,
            MAX_DELIVERY_BYTES,
        )?;
        Ok(Self(bytes))
    }

    /// The wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Names this sealing of a bundle: Blake3 of the wire bytes. The same bundle
    /// sealed again has another id.
    pub fn id(&self) -> Hash {
        Hash::of(&self.0)
    }

    /// Opens the delivery with its recipient's key.
    pub fn open(&self, recipient: &SecretKey) -> Result<OpenedDelivery, DeliveryError> {
        let encoded = open_box(&self.0[1..], recipient, DELIVERY_CONTEXT)?;
        let bundle = Bundle::decode(&encoded).map_err(DeliveryError::Bundle)?;
        let author = sole_author(&bundle)?;
        Ok(OpenedDelivery { bundle, author })
    }
}

/// A station's signed receipt only its author can open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedAnswer(Vec<u8>);

/// What a [`SealedAnswer`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedAnswer {
    /// The receipt, its station signature checked.
    pub receipt: SignedReceipt,
    /// The signed receipt as it is carried unsealed
    /// ([`receipt::encode_signed`]).
    pub receipt_bytes: Vec<u8>,
}

impl OpenedAnswer {
    /// Names the receipt however it arrived: Blake3 of
    /// [`receipt_bytes`](Self::receipt_bytes), not of the sealed bytes, which
    /// differ each time it is sealed.
    pub fn receipt_id(&self) -> Hash {
        Hash::of(&self.receipt_bytes)
    }
}

impl SealedAnswer {
    /// Seals `receipt` to `author`. `delivery` is the id of the sealed delivery
    /// it answers, when there was one.
    pub fn seal(
        receipt: &SignedReceipt,
        author: &PublicKey,
        delivery: Option<Hash>,
    ) -> Result<Self, DeliveryError> {
        let encoded = receipt::encode_signed(receipt);
        let over = (encoded.len() + 1).saturating_sub(ANSWER_FILL_BYTES);
        let content_len = ANSWER_FILL_BYTES + over.next_multiple_of(ANSWER_STEP_BYTES);
        let boxed = sealed::seal(author, &pad(encoded, content_len), ANSWER_CONTEXT)?;
        let mut bytes = vec![ANSWER_VERSION];
        bytes.extend_from_slice(&delivery.map_or([0; 32], |id| id.to_bytes()));
        bytes.extend_from_slice(&boxed.to_bytes());
        Self::parse(bytes)
    }

    /// Takes carried bytes, checking their size and version but not yet opening
    /// them.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, DeliveryError> {
        check_shape(&bytes, ANSWER_VERSION, ANSWER_OVERHEAD, MAX_ANSWER_BYTES)?;
        Ok(Self(bytes))
    }

    /// The wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The delivery this says it answers. Nothing signs it, so it is a hint: a
    /// reader who can open the answer checks the receipt's records against what
    /// that delivery held.
    pub fn delivery_id(&self) -> Option<Hash> {
        let mut id = [0; 32];
        id.copy_from_slice(&self.0[1..33]);
        (id != [0; 32]).then(|| Hash::from_bytes(id))
    }

    /// Opens the answer with its author's key and checks that `station` signed
    /// the receipt.
    pub fn open(
        &self,
        author: &SecretKey,
        station: &PublicKey,
    ) -> Result<OpenedAnswer, DeliveryError> {
        let receipt_bytes = open_box(&self.0[33..], author, ANSWER_CONTEXT)?;
        let receipt = receipt::decode_signed(&receipt_bytes).map_err(DeliveryError::Receipt)?;
        // Other bytes that decode to the same receipt would give it another id.
        if receipt::encode_signed(&receipt) != receipt_bytes {
            return Err(DeliveryError::Receipt(crate::Error::Cbor(
                "not in canonical form".into(),
            )));
        }
        if &receipt.signer != station
            || receipt.payload.station.public_key() != station
            || receipt.verify().is_err()
        {
            return Err(DeliveryError::NotFromStation);
        }
        Ok(OpenedAnswer {
            receipt,
            receipt_bytes,
        })
    }
}

fn check_shape(
    bytes: &[u8],
    version: u8,
    overhead: usize,
    max: usize,
) -> Result<(), DeliveryError> {
    if bytes.len() > max {
        return Err(DeliveryError::TooLarge {
            found: bytes.len(),
            max,
        });
    }
    match bytes.first() {
        Some(&first) if first == version => {}
        // CBOR's major type 5, a map.
        Some(&first) if first >> 5 == 5 => return Err(DeliveryError::NotSealed),
        Some(&first) => return Err(DeliveryError::UnknownVersion(first)),
        None => return Err(DeliveryError::TooShort),
    }
    if bytes.len() < overhead {
        return Err(DeliveryError::TooShort);
    }
    Ok(())
}

fn open_box(boxed: &[u8], key: &SecretKey, context: &str) -> Result<Vec<u8>, DeliveryError> {
    let boxed = SealedBox::from_bytes(boxed).map_err(|_| DeliveryError::TooShort)?;
    let content = sealed::open(&boxed, key, context).map_err(|_| DeliveryError::NotForThisKey)?;
    unpad(content)
}

/// `body`, a `0x80` byte, then zeros up to `len` (ISO/IEC 7816-4).
fn pad(mut body: Vec<u8>, len: usize) -> Vec<u8> {
    body.push(0x80);
    body.resize(len, 0);
    body
}

fn unpad(mut content: Vec<u8>) -> Result<Vec<u8>, DeliveryError> {
    let marker = content
        .iter()
        .rposition(|&byte| byte != 0)
        .filter(|&at| content[at] == 0x80)
        .ok_or(DeliveryError::BadPadding)?;
    content.truncate(marker);
    Ok(content)
}

fn sole_author(bundle: &Bundle) -> Result<PublicKey, DeliveryError> {
    let mut signers = bundle.entries.iter().map(|entry| entry.signer);
    let first = signers.next().ok_or(DeliveryError::NoEntries)?;
    if signers.any(|signer| signer != first) {
        return Err(DeliveryError::ManyAuthors);
    }
    Ok(first)
}
