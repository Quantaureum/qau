// Quantaureum Rust SDK source, version 1.0.0.
//! Account structure and methods.
//!
//! This module provides the core Account structure for managing private keys
//! and deriving addresses.

use k256::ecdsa::SigningKey;

use crate::error::{Error, Result};
use crate::types::Address;

/// An account representing a blockchain identity with a private key.
///
/// The canonical Quantaureum account model is Dilithium3-based, which this
/// secp256k1-only SDK cannot reproduce. All account creation entrypoints fail
/// closed with [`Error::Secp256k1NotSupported`] so the SDK never hands out an
/// address the node cannot spend from. The signing methods also fail closed.
pub struct Account {
    /// The ECDSA signing key (private key)
    signing_key: SigningKey,
    /// The derived address
    address: Address,
    /// Optional mnemonic phrase (always `None` while mnemonic derivation is
    /// fail-closed; kept for API compatibility)
    mnemonic: Option<String>,
}

impl Account {
    /// Fail-closed: random secp256k1 account creation is not supported.
    ///
    /// Quantaureum requires Dilithium3 keys, so a randomly generated
    /// secp256k1 address is unspendable on the network.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Secp256k1NotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error};
    ///
    /// let err = Account::new().unwrap_err();
    /// assert!(matches!(err, Error::Secp256k1NotSupported));
    /// ```
    pub fn new() -> Result<Self> {
        Err(Error::Secp256k1NotSupported)
    }

    /// Fail-closed: importing a secp256k1 private key is not supported.
    ///
    /// # Arguments
    ///
    /// * `key` - Accepted for API compatibility; not used.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Secp256k1NotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error};
    ///
    /// let key = [1u8; 32];
    /// let err = Account::from_private_key(&key).unwrap_err();
    /// assert!(matches!(err, Error::Secp256k1NotSupported));
    /// ```
    pub fn from_private_key(_key: &[u8]) -> Result<Self> {
        Err(Error::Secp256k1NotSupported)
    }

    /// Fail-closed: importing a secp256k1 private key is not supported.
    ///
    /// # Arguments
    ///
    /// * `hex` - Accepted for API compatibility; not used.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Secp256k1NotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error};
    ///
    /// let hex_key = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    /// let err = Account::from_private_key_hex(hex_key).unwrap_err();
    /// assert!(matches!(err, Error::Secp256k1NotSupported));
    /// ```
    pub fn from_private_key_hex(_hex: &str) -> Result<Self> {
        Err(Error::Secp256k1NotSupported)
    }

    /// Creates an account from a BIP-39 mnemonic phrase.
    ///
    /// Fail-closed by design (GHSA-v5c2-h66v-2mw4): the canonical Quantaureum
    /// mnemonic derivation is post-quantum — Dilithium3 keys are derived via
    /// HKDF-SHA256 over the raw mnemonic bytes at path m/44'/1668'/0'/0/0, and
    /// the address is the last 20 bytes of SHA3-256 over the 1952-byte public
    /// key. This SDK is secp256k1-only and cannot reproduce that derivation,
    /// so it refuses to return an address the node cannot spend from.
    ///
    /// # Arguments
    ///
    /// * `phrase` - Accepted for API compatibility; not used.
    /// * `path` - Accepted for API compatibility; not used.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::MnemonicNotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error};
    ///
    /// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// let err = Account::from_mnemonic(phrase, "m/44'/1668'/0'/0/0").unwrap_err();
    /// assert!(matches!(err, Error::MnemonicNotSupported));
    /// ```
    pub fn from_mnemonic(phrase: &str, path: &str) -> Result<Self> {
        super::mnemonic::from_mnemonic(phrase, path)
    }

    /// Generates a new random mnemonic phrase.
    ///
    /// # Arguments
    ///
    /// * `word_count` - The number of words (12, 15, 18, 21, or 24)
    ///
    /// # Returns
    ///
    /// A `Result` containing the mnemonic phrase as a string.
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::Account;
    ///
    /// let mnemonic = Account::generate_mnemonic(12).unwrap();
    /// println!("Mnemonic: {}", mnemonic);
    /// ```
    pub fn generate_mnemonic(word_count: usize) -> Result<String> {
        super::mnemonic::generate_mnemonic(word_count)
    }

    /// Returns the account's address.
    ///
    /// # Returns
    ///
    /// The derived Address for this account.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Returns the private key as a 32-byte array.
    ///
    /// # Returns
    ///
    /// A 32-byte array containing the private key.
    ///
    /// # Security
    ///
    /// Handle the returned bytes with care. Never log or expose private keys.
    pub fn private_key(&self) -> [u8; 32] {
        self.private_key_bytes()
    }

    /// Returns the private key as a 32-byte array.
    ///
    /// # Returns
    ///
    /// A 32-byte array containing the private key.
    pub fn private_key_bytes(&self) -> [u8; 32] {
        let bytes = self.signing_key.to_bytes();
        let mut result = [0u8; 32];
        result.copy_from_slice(&bytes[..]);
        result
    }

    /// Returns the private key as a hexadecimal string with "0x" prefix.
    ///
    /// # Returns
    ///
    /// A hexadecimal string representation of the private key.
    ///
    /// # Security
    ///
    /// Handle the returned string with care. Never log or expose private keys.
    pub fn private_key_hex(&self) -> String {
        format!("0x{}", hex::encode(self.signing_key.to_bytes()))
    }

    /// Returns the mnemonic phrase if the account was created from one.
    ///
    /// # Returns
    ///
    /// An `Option` containing the mnemonic phrase, or `None` if the account
    /// was not created from a mnemonic.
    pub fn mnemonic(&self) -> Option<&str> {
        self.mnemonic.as_deref()
    }

    /// Returns a reference to the internal signing key.
    ///
    /// This is used internally for signing operations.
    #[allow(dead_code)]
    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Fail-closed: secp256k1 transaction signing is not supported.
    ///
    /// # Arguments
    ///
    /// * `tx` - Accepted for API compatibility; not used.
    /// * `chain_id` - Accepted for API compatibility; not used.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Secp256k1NotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error, types::TransactionRequest};
    ///
    /// let account_api_is_fail_closed = Account::new().is_err();
    /// assert!(account_api_is_fail_closed);
    /// ```
    pub fn sign_transaction(
        &self,
        _tx: &crate::types::TransactionRequest,
        _chain_id: u64,
    ) -> Result<crate::types::SignedTransaction> {
        Err(Error::Secp256k1NotSupported)
    }

    /// Fail-closed: secp256k1 message signing is not supported.
    ///
    /// # Arguments
    ///
    /// * `message` - Accepted for API compatibility; not used.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Secp256k1NotSupported`].
    ///
    /// # Examples
    ///
    /// ```
    /// use quantaureum_sdk::{Account, Error};
    ///
    /// let err = Account::new().unwrap_err();
    /// assert!(matches!(err, Error::Secp256k1NotSupported));
    /// ```
    pub fn sign_message(&self, _message: &[u8]) -> Result<super::signing::Signature> {
        Err(Error::Secp256k1NotSupported)
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("address", &self.address)
            .field("has_mnemonic", &self.mnemonic.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_new_fail_closed() {
        let err = Account::new().unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_account_from_private_key_fail_closed() {
        let key = [1u8; 32];
        let err = Account::from_private_key(&key).unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
        let err = Account::from_private_key(&[1u8; 16]).unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_account_from_private_key_hex_fail_closed() {
        let hex_key = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = Account::from_private_key_hex(hex_key).unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
        let err = Account::from_private_key_hex("0xgg").unwrap_err();
        assert!(matches!(err, Error::Secp256k1NotSupported));
    }

    #[test]
    fn test_account_from_mnemonic_fail_closed() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let err = Account::from_mnemonic(phrase, "m/44'/1668'/0'/0/0").unwrap_err();
        assert!(matches!(err, Error::MnemonicNotSupported));
    }

    #[test]
    fn test_secp256k1_error_names_canonical_alternative() {
        let message = Error::Secp256k1NotSupported.to_string();
        assert!(message.contains("Dilithium3"));
        assert!(message.contains("unspendable"));
        assert!(message.contains("Go SDK"));
    }

    #[test]
    fn test_generate_mnemonic_still_works() {
        let mnemonic = Account::generate_mnemonic(12).unwrap();
        assert_eq!(mnemonic.split_whitespace().count(), 12);
    }
}
