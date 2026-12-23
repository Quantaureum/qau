// Quantaureum Rust SDK source, version 1.0.0.
//! Message and transaction signing.
//!
//! This module provides signature creation and verification functionality.

use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};

use crate::error::{Error, Result};
use crate::types::Address;
use crate::utils::keccak256;

/// An ECDSA signature with recovery ID.
///
/// The signature consists of:
/// - `r`: The R component (32 bytes)
/// - `s`: The S component (32 bytes)
/// - `v`: The recovery ID (0 or 1, often encoded as 27 or 28)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The R component of the signature
    pub r: [u8; 32],
    /// The S component of the signature
    pub s: [u8; 32],
    /// The recovery ID (v value)
    pub v: u8,
}

impl Signature {
    /// Creates a new Signature from components.
    pub fn new(r: [u8; 32], s: [u8; 32], v: u8) -> Self {
        Signature { r, s, v }
    }

    /// Converts the signature to a 65-byte array.
    ///
    /// The format is: r (32 bytes) || s (32 bytes) || v (1 byte)
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut bytes = [0u8; 65];
        bytes[..32].copy_from_slice(&self.r);
        bytes[32..64].copy_from_slice(&self.s);
        bytes[64] = self.v;
        bytes
    }

    /// Creates a Signature from a 65-byte array.
    ///
    /// The format is: r (32 bytes) || s (32 bytes) || v (1 byte)
    pub fn from_bytes(bytes: &[u8; 65]) -> Result<Self> {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..64]);
        let v = bytes[64];

        Ok(Signature { r, s, v })
    }

    /// Converts the signature to a hexadecimal string with "0x" prefix.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.to_bytes()))
    }

    /// Creates a Signature from a hexadecimal string.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let hex_str = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        let bytes = hex::decode(hex_str).map_err(|e| Error::InvalidHex(e.to_string()))?;

        if bytes.len() != 65 {
            return Err(Error::Signing(format!(
                "expected 65 bytes, got {}",
                bytes.len()
            )));
        }

        let mut arr = [0u8; 65];
        arr.copy_from_slice(&bytes);
        Self::from_bytes(&arr)
    }

    /// Recovers the signer's address from the signature and message hash.
    ///
    /// # Arguments
    ///
    /// * `message_hash` - The 32-byte hash of the message that was signed
    ///
    /// # Returns
    ///
    /// The address of the signer, or an error if recovery fails.
    pub fn recover(&self, message_hash: &[u8; 32]) -> Result<Address> {
        // Reconstruct the k256 signature
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&self.r);
        sig_bytes[32..].copy_from_slice(&self.s);

        let signature = k256::ecdsa::Signature::from_slice(&sig_bytes)
            .map_err(|e| Error::Signing(format!("invalid signature: {}", e)))?;

        // Convert v to recovery ID (0 or 1)
        let recovery_id = if self.v >= 27 {
            RecoveryId::try_from(self.v - 27)
        } else {
            RecoveryId::try_from(self.v)
        }
        .map_err(|e| Error::Signing(format!("invalid recovery id: {}", e)))?;

        // Recover the verifying key
        let verifying_key =
            VerifyingKey::recover_from_prehash(message_hash, &signature, recovery_id)
                .map_err(|e| Error::Signing(format!("recovery failed: {}", e)))?;

        // Derive address from verifying key
        let public_key = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key.as_bytes();
        let hash = keccak256(&public_key_bytes[1..]);

        let mut address_bytes = [0u8; 20];
        address_bytes.copy_from_slice(&hash[12..]);

        Ok(Address::from_bytes(address_bytes))
    }
}

/// Fail-closed: secp256k1 message signing is not supported.
///
/// Quantaureum requires Dilithium3 signatures; the node rejects secp256k1
/// signatures, so this function always fails closed.
///
/// # Arguments
///
/// * `signing_key` - Accepted for API compatibility; not used.
/// * `message` - Accepted for API compatibility; not used.
///
/// # Errors
///
/// Always returns [`Error::Secp256k1NotSupported`].
pub fn sign_message(_signing_key: &SigningKey, _message: &[u8]) -> Result<Signature> {
    Err(Error::Secp256k1NotSupported)
}

/// Hashes a message using the Ethereum signed message format.
///
/// The message is prefixed with "\x19Ethereum Signed Message:\n{length}"
/// before hashing.
pub fn hash_message(message: &[u8]) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut data = prefix.into_bytes();
    data.extend_from_slice(message);
    keccak256(&data)
}

/// Fail-closed: secp256k1 hash signing is not supported.
///
/// # Arguments
///
/// * `signing_key` - Accepted for API compatibility; not used.
/// * `hash` - Accepted for API compatibility; not used.
///
/// # Errors
///
/// Always returns [`Error::Secp256k1NotSupported`].
pub fn sign_hash(_signing_key: &SigningKey, _hash: &[u8; 32]) -> Result<Signature> {
    Err(Error::Secp256k1NotSupported)
}

/// Fail-closed: secp256k1 transaction signing is not supported.
///
/// # Arguments
///
/// * `signing_key` - Accepted for API compatibility; not used.
/// * `tx` - Accepted for API compatibility; not used.
/// * `chain_id` - Accepted for API compatibility; not used.
///
/// # Errors
///
/// Always returns [`Error::Secp256k1NotSupported`].
pub fn sign_transaction(
    _signing_key: &SigningKey,
    _tx: &crate::types::TransactionRequest,
    _chain_id: u64,
) -> Result<crate::types::SignedTransaction> {
    Err(Error::Secp256k1NotSupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_to_bytes_roundtrip() {
        let sig = Signature {
            r: [1u8; 32],
            s: [2u8; 32],
            v: 27,
        };

        let bytes = sig.to_bytes();
        let recovered = Signature::from_bytes(&bytes).unwrap();

        assert_eq!(sig, recovered);
    }

    #[test]
    fn test_signature_to_hex_roundtrip() {
        let sig = Signature {
            r: [0xab; 32],
            s: [0xcd; 32],
            v: 28,
        };

        let hex = sig.to_hex();
        let recovered = Signature::from_hex(&hex).unwrap();

        assert_eq!(sig, recovered);
    }

    #[test]
    fn test_sign_message_fail_closed() {
        let key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let err = sign_message(&key, b"Hello, Quantaureum!").unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_sign_hash_fail_closed() {
        let key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let hash = keccak256(b"test data");
        let err = sign_hash(&key, &hash).unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_sign_transaction_fail_closed() {
        use crate::types::{Address, TransactionRequest, U256};

        let key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let to = Address::from_hex("0x1234567890123456789012345678901234567890").unwrap();
        let tx = TransactionRequest::new()
            .to(to)
            .value(U256::from(1000))
            .gas(21000)
            .gas_price(U256::from(20_000_000_000u64))
            .nonce(0);

        let err = sign_transaction(&key, &tx, 1u64).unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_hash_message_format() {
        // Test that hash_message produces expected format
        let message = b"test";
        let hash = hash_message(message);

        // The hash should be 32 bytes
        assert_eq!(hash.len(), 32);

        // Same message should produce same hash
        let hash2 = hash_message(message);
        assert_eq!(hash, hash2);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        // Feature: quantaureum-rust-sdk, Property 2: Signature bytes round-trip
        // For any valid signature, converting to bytes and back should preserve the signature.
        // Validates: Requirements 2.4
        #[test]
        fn prop_signature_bytes_roundtrip(r: [u8; 32], s: [u8; 32], v in 27u8..=28u8) {
            let sig = Signature::new(r, s, v);
            let bytes = sig.to_bytes();
            let recovered = Signature::from_bytes(&bytes).unwrap();

            prop_assert_eq!(sig, recovered, "Signature should survive bytes roundtrip");
        }

        // Feature: quantaureum-rust-sdk, Property 2: Signature hex round-trip
        // For any valid signature, converting to hex and back should preserve the signature.
        // Validates: Requirements 2.4
        #[test]
        fn prop_signature_hex_roundtrip(r: [u8; 32], s: [u8; 32], v in 27u8..=28u8) {
            let sig = Signature::new(r, s, v);
            let hex = sig.to_hex();
            let recovered = Signature::from_hex(&hex).unwrap();

            prop_assert_eq!(sig, recovered, "Signature should survive hex roundtrip");
        }
    }
}
