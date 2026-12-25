//! Device-bound sessions, feature `device`: the keys of an account's
//! devices, and the challenges and proofs that keep a bound session valid.
//!
//! A device (a browser, an app install) makes a key pair that never leaves
//! it (WebCrypto with `extractable: false`, a platform key store) and binds
//! its public key to the account. A session issued with
//! [`SessionSpec::device`](crate::SessionSpec::device) then validates only
//! while the device has signed a fresh challenge with that key, so a stolen
//! token alone is worth nothing. Signatures are checked by crypt-io
//! (ECDSA P-256 with SHA-256, Ed25519).

use std::fmt;

use crypt_io::{
    Zeroizing,
    sign::{EcdsaP256PublicKey, Ed25519PublicKey},
};

use crate::error::{Error, Result};

/// Format of a stored device record.
const FORMAT: u8 = 1;
/// Algorithm codes in device records.
const ALG_P256: u8 = 1;
const ALG_ED25519: u8 = 2;
/// Length of an uncompressed SEC1 P-256 point.
const P256_KEY_LEN: usize = 65;
/// Length of an Ed25519 public key.
const ED25519_KEY_LEN: usize = 32;
/// Length of a P-256 signature as `r || s`, and of an Ed25519 signature.
pub(crate) const SIGNATURE_LEN: usize = 64;

/// A device's public key, for [`Auth::bind_device`](crate::Auth::bind_device).
///
/// ```
/// use nex_db::DeviceKey;
/// // What WebCrypto's `exportKey("raw", publicKey)` gives for ECDSA P-256:
/// // an uncompressed point of 65 bytes. Anything else is refused.
/// assert!(DeviceKey::p256(&[4; 65]).is_err());
/// assert!(DeviceKey::p256(&[4; 33]).is_err());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceKey {
    pub(crate) algorithm: DeviceAlgorithm,
    pub(crate) bytes: Vec<u8>,
}

impl DeviceKey {
    /// An ECDSA P-256 key as an uncompressed SEC1 point (`0x04 || x || y`,
    /// 65 bytes): what WebCrypto's `exportKey("raw", key)` gives. The device
    /// signs with ECDSA over SHA-256 and sends the signature as `r || s`
    /// (64 bytes), as WebCrypto's `sign` returns it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the bytes are not an uncompressed point on
    /// the curve.
    pub fn p256(sec1: &[u8]) -> Result<DeviceKey> {
        if sec1.len() != P256_KEY_LEN || sec1[0] != 0x04 {
            return Err(Error::invalid(
                "device key",
                "not an uncompressed P-256 point",
            ));
        }
        EcdsaP256PublicKey::from_sec1(sec1)
            .map_err(|_| Error::invalid("device key", "not a point on P-256"))?;
        Ok(DeviceKey {
            algorithm: DeviceAlgorithm::P256,
            bytes: sec1.to_vec(),
        })
    }

    /// An Ed25519 public key (32 bytes). The device signs the challenge
    /// itself, and sends the 64-byte signature.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when crypt-io refuses the key.
    pub fn ed25519(key: &[u8; 32]) -> Result<DeviceKey> {
        Ed25519PublicKey::from_bytes(key)
            .map_err(|_| Error::invalid("device key", "not an Ed25519 key"))?;
        Ok(DeviceKey {
            algorithm: DeviceAlgorithm::Ed25519,
            bytes: key.to_vec(),
        })
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> DeviceAlgorithm {
        self.algorithm
    }

    /// The key from its algorithm code and bytes, checked as the
    /// constructors check it.
    pub(crate) fn from_parts(code: u8, bytes: &[u8]) -> Result<DeviceKey> {
        match code {
            ALG_P256 => DeviceKey::p256(bytes),
            ALG_ED25519 => {
                let key = <&[u8; ED25519_KEY_LEN]>::try_from(bytes)
                    .map_err(|_| Error::invalid("device key", "not an Ed25519 key"))?;
                DeviceKey::ed25519(key)
            }
            _ => Err(Error::invalid("device key", "an unknown algorithm")),
        }
    }

    /// The key's algorithm code.
    pub(crate) fn code(&self) -> u8 {
        match self.algorithm {
            DeviceAlgorithm::P256 => ALG_P256,
            DeviceAlgorithm::Ed25519 => ALG_ED25519,
        }
    }

    /// True when `signature` is this key's signature of `message`. Any
    /// key or signature that does not parse is a failed check.
    pub(crate) fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        match self.algorithm {
            DeviceAlgorithm::P256 => EcdsaP256PublicKey::from_sec1(&self.bytes)
                .and_then(|key| key.check_sha256_fixed(message, signature))
                .is_ok(),
            DeviceAlgorithm::Ed25519 => <&[u8; ED25519_KEY_LEN]>::try_from(&self.bytes[..])
                .ok()
                .and_then(|bytes| Ed25519PublicKey::from_bytes(bytes).ok())
                .is_some_and(|key| key.check(message, signature).is_ok()),
        }
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The algorithm of a device key.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceAlgorithm {
    /// ECDSA P-256 with SHA-256.
    P256,
    /// Ed25519.
    Ed25519,
}

/// The id of a device bound to an account, made at random when it is
/// bound: for issuing bound sessions, listing, and removing it. Its text
/// form is 32 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub(crate) [u8; 16]);

impl DeviceId {
    /// A new random id.
    pub(crate) fn generate() -> Result<DeviceId> {
        let random =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let mut id = [0; 16];
        id.copy_from_slice(&random[..16]);
        Ok(DeviceId(id))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for DeviceId {
    type Err = Error;

    fn from_str(text: &str) -> Result<DeviceId> {
        let bad = || Error::invalid("device id", "not 32 hex digits");
        if text.len() != 32 {
            return Err(bad());
        }
        let mut id = [0; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2).ok_or_else(bad)?, 16)
                .map_err(|_| bad())?;
        }
        Ok(DeviceId(id))
    }
}

/// One device of an account, as [`devices`](crate::Auth::devices) lists
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub(crate) id: DeviceId,
    pub(crate) created_ms: u64,
    pub(crate) algorithm: DeviceAlgorithm,
}

impl DeviceInfo {
    /// The device's id.
    #[must_use]
    pub const fn id(&self) -> DeviceId {
        self.id
    }

    /// When it was bound.
    #[must_use]
    pub fn created_at(&self) -> std::time::SystemTime {
        crate::core::time_of(self.created_ms)
    }

    /// Its key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> DeviceAlgorithm {
        self.algorithm
    }
}

/// A challenge for a device, from
/// [`device_challenge`](crate::Auth::device_challenge): the device signs
/// exactly these 32 bytes with its key and sends the signature to
/// [`prove_device`](crate::Auth::prove_device). It works once, within
/// five minutes, and only in the process that made it.
pub struct DeviceChallenge {
    pub(crate) bytes: Zeroizing<[u8; 32]>,
}

impl DeviceChallenge {
    /// The challenge's 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The challenge in base64url without padding, as pages usually carry
    /// it.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        base64url_encode(&self.bytes[..])
    }
}

impl fmt::Debug for DeviceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceChallenge").finish_non_exhaustive()
    }
}

/// A stored device: its key and when it was bound. The account and the
/// device's id are in the record's store key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceRecord {
    pub(crate) key: DeviceKey,
    pub(crate) created_ms: u64,
}

impl DeviceRecord {
    /// `format u8 (1)`, `algorithm u8`, `key length u8`, key bytes,
    /// `created ms u64`.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11 + self.key.bytes.len());
        out.push(FORMAT);
        out.push(self.key.code());
        out.push(self.key.bytes.len() as u8);
        out.extend_from_slice(&self.key.bytes);
        out.extend_from_slice(&self.created_ms.to_le_bytes());
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<DeviceRecord> {
        let corrupt = || Error::corrupt("a device record", 0);
        let [format, code, len, rest @ ..] = bytes else {
            return Err(corrupt());
        };
        let len = usize::from(*len);
        if *format != FORMAT || rest.len() != len + 8 {
            return Err(corrupt());
        }
        let key = DeviceKey::from_parts(*code, &rest[..len]).map_err(|_| corrupt())?;
        let mut created = [0; 8];
        created.copy_from_slice(&rest[len..]);
        Ok(DeviceRecord {
            key,
            created_ms: u64::from_le_bytes(created),
        })
    }
}

/// Base64url without padding.
fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Runs this module's decoders on `data`, for fuzzing and tests.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = DeviceRecord::decode(data);
    if let Some((&code, bytes)) = data.split_first() {
        let _ = DeviceKey::from_parts(code, bytes);
    }
}

#[cfg(test)]
mod tests {
    use crypt_io::sign::{EcdsaP256SigningKey, Ed25519SigningKey};

    use super::*;

    #[test]
    fn test_device_id_text_round_trips() {
        let id = DeviceId([0xAB; 16]);
        let text = id.to_string();
        assert_eq!(text, "ab".repeat(16));
        assert_eq!(text.parse::<DeviceId>().unwrap(), id);
        assert!("ab".parse::<DeviceId>().is_err());
        assert!("zz".repeat(16).parse::<DeviceId>().is_err());
    }

    #[test]
    fn test_keys_are_checked_when_made() {
        let p256 = EcdsaP256SigningKey::generate().unwrap();
        let point = p256.public_key_sec1();
        assert!(DeviceKey::p256(&point).is_ok());
        // Compressed, or off the curve, or the wrong length: refused.
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02 | (point[64] & 1);
        compressed[1..].copy_from_slice(&point[1..33]);
        assert!(DeviceKey::p256(&compressed).is_err());
        let mut off = point;
        off[64] ^= 1;
        assert!(DeviceKey::p256(&off).is_err());
        assert!(DeviceKey::p256(&point[..64]).is_err());
        let ed = Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
        assert!(DeviceKey::ed25519(&ed.public_key()).is_ok());
    }

    #[test]
    fn test_signatures_verify_and_anything_else_does_not() {
        let message = [9u8; 32];
        let p256 = EcdsaP256SigningKey::generate().unwrap();
        let key = DeviceKey::p256(&p256.public_key_sec1()).unwrap();
        let signature = p256.sign_sha256_fixed(&message);
        assert!(key.verifies(&message, &signature));
        assert!(!key.verifies(&[8; 32], &signature));
        assert!(!key.verifies(&message, &signature[..63]));
        let ed = Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
        let key = DeviceKey::ed25519(&ed.public_key()).unwrap();
        let mut signature = ed.sign(&message);
        assert!(key.verifies(&message, &signature));
        signature[0] ^= 1;
        assert!(!key.verifies(&message, &signature));
    }

    #[test]
    fn test_record_round_trips_and_damage_is_corrupt() {
        let ed = Ed25519SigningKey::from_seed(&[3; 32]).unwrap();
        let record = DeviceRecord {
            key: DeviceKey::ed25519(&ed.public_key()).unwrap(),
            created_ms: 1234,
        };
        let bytes = record.encode();
        assert_eq!(DeviceRecord::decode(&bytes).unwrap(), record);
        for cut in 0..bytes.len() {
            assert!(DeviceRecord::decode(&bytes[..cut]).is_err());
        }
        let mut other = bytes.clone();
        other[1] = 9;
        assert!(DeviceRecord::decode(&other).is_err());
        let mut longer = bytes;
        longer.push(0);
        assert!(DeviceRecord::decode(&longer).is_err());
    }

    #[test]
    fn test_challenge_debug_shows_nothing_and_base64url_has_no_padding() {
        let challenge = DeviceChallenge {
            bytes: Zeroizing::new([0xFF; 32]),
        };
        assert_eq!(format!("{challenge:?}"), "DeviceChallenge { .. }");
        assert_eq!(challenge.to_base64url().len(), 43);
        assert!(
            challenge
                .to_base64url()
                .chars()
                .all(|c| c == '_' || c == '8')
        );
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
    }
}
