// Quantaureum Rust SDK source, version 1.0.0.
//! Mnemonic phrase support (BIP-39).
//!
//! This module provides mnemonic phrase generation. Mnemonic-based key
//! derivation is fail-closed: see [`from_mnemonic`].

use bip39::{Language, Mnemonic};

use crate::error::{Error, Result};

use super::account::Account;

/// Canonical Quantaureum BIP-44 derivation path (coin type 1668, the mainnet
/// chain ID). Kept exported for API compatibility; mnemonic-based key
/// derivation itself is fail-closed (see [`from_mnemonic`]).
pub const DEFAULT_DERIVATION_PATH: &str = "m/44'/1668'/0'/0/0";

/// Generates a new random mnemonic phrase.
///
/// # Arguments
///
/// * `word_count` - The number of words in the mnemonic (12, 15, 18, 21, or 24)
///
/// # Returns
///
/// A `Result` containing the mnemonic phrase as a string.
///
/// # Errors
///
/// Returns `Error::InvalidMnemonic` if the word count is not valid.
///
/// # Examples
///
/// ```
/// use quantaureum_sdk::accounts::mnemonic::generate_mnemonic;
///
/// let mnemonic = generate_mnemonic(12).unwrap();
/// println!("Mnemonic: {}", mnemonic);
/// ```
pub fn generate_mnemonic(word_count: usize) -> Result<String> {
    // Validate word count
    crate::utils::validation::validate_mnemonic_word_count(word_count)?;

    // Calculate entropy bytes needed for word count
    // 12 words = 128 bits = 16 bytes
    // 15 words = 160 bits = 20 bytes
    // 18 words = 192 bits = 24 bytes
    // 21 words = 224 bits = 28 bytes
    // 24 words = 256 bits = 32 bytes
    let entropy_bytes = match word_count {
        12 => 16,
        15 => 20,
        18 => 24,
        21 => 28,
        24 => 32,
        _ => unreachable!(), // Already validated above
    };

    // Generate random entropy from the OS CSPRNG.
    let mut entropy = vec![0u8; entropy_bytes];
    getrandom::fill(&mut entropy).map_err(|e| Error::Signing(format!("entropy: {e}")))?;

    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;

    Ok(mnemonic.to_string())
}

/// Creates an Account from a mnemonic phrase.
///
/// Fail-closed by design (GHSA-v5c2-h66v-2mw4): the canonical Quantaureum
/// mnemonic derivation is post-quantum — Dilithium3 keys are derived via
/// HKDF-SHA256 over the raw mnemonic bytes at path m/44'/1668'/0'/0/0, and the
/// address is the last 20 bytes of SHA3-256 over the 1952-byte public key.
/// This SDK is secp256k1-only and cannot reproduce that derivation, so it
/// refuses to return an address the node cannot spend from. (Previously this
/// function silently derived Ethereum-style secp256k1 keys, producing
/// unspendable addresses.)
///
/// # Arguments
///
/// * `_phrase` - Accepted for API compatibility; not used.
/// * `_path` - Accepted for API compatibility; not used.
///
/// # Errors
///
/// Always returns [`Error::MnemonicNotSupported`].
///
/// # Examples
///
/// ```
/// use quantaureum_sdk::{accounts, Error};
///
/// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// let err = accounts::mnemonic::from_mnemonic(
///     phrase,
///     accounts::mnemonic::DEFAULT_DERIVATION_PATH,
/// )
/// .unwrap_err();
/// assert!(matches!(err, Error::MnemonicNotSupported));
/// ```
pub fn from_mnemonic(_phrase: &str, _path: &str) -> Result<Account> {
    Err(Error::MnemonicNotSupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical public cross-SDK test mnemonic (BIP-39 test vector #1).
    const TEST_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn test_generate_mnemonic_12_words() {
        let mnemonic = generate_mnemonic(12).unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12);
    }

    #[test]
    fn test_generate_mnemonic_24_words() {
        let mnemonic = generate_mnemonic(24).unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 24);
    }

    #[test]
    fn test_generate_mnemonic_invalid_count() {
        let result = generate_mnemonic(13);
        assert!(result.is_err());
    }

    #[test]
    fn test_default_path_is_canonical_coin_type() {
        // Coin type must be 1668 (Quantaureum mainnet chain ID), not 60
        // (Ethereum). Kept exported for API compatibility.
        assert_eq!(DEFAULT_DERIVATION_PATH, "m/44'/1668'/0'/0/0");
    }

    #[test]
    fn test_from_mnemonic_fails_closed() {
        let result = from_mnemonic(TEST_PHRASE, DEFAULT_DERIVATION_PATH);
        assert!(matches!(result, Err(Error::MnemonicNotSupported)));
    }

    #[test]
    fn test_from_mnemonic_fails_closed_for_any_path() {
        let result = from_mnemonic(TEST_PHRASE, "m/44'/1668'/0'/0/7");
        assert!(matches!(result, Err(Error::MnemonicNotSupported)));
    }

    #[test]
    fn test_from_mnemonic_error_mentions_canonical_alternative() {
        let err = from_mnemonic(TEST_PHRASE, DEFAULT_DERIVATION_PATH).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Dilithium3"));
        assert!(msg.contains("m/44'/1668'/0'/0/0"));
    }

    #[test]
    fn test_generated_mnemonic_is_parseable() {
        // Generated phrases remain valid BIP-39; only key derivation is
        // fail-closed.
        let phrase = generate_mnemonic(12).unwrap();
        let parsed = Mnemonic::parse_in_normalized(Language::English, &phrase);
        assert!(parsed.is_ok());
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        // Feature: quantaureum-rust-sdk, Property 3: Mnemonic Derivation Fail-Closed
        // For any generated mnemonic phrase, from_mnemonic SHALL fail with
        // Error::MnemonicNotSupported instead of producing a spendable-looking
        // account derived from incompatible secp256k1 keys.
        #[test]
        fn prop_from_mnemonic_fails_closed(word_count in prop::sample::select(vec![12usize, 15, 18, 21, 24])) {
            let phrase = generate_mnemonic(word_count).unwrap();
            let result = from_mnemonic(&phrase, DEFAULT_DERIVATION_PATH);
            prop_assert!(
                matches!(result, Err(Error::MnemonicNotSupported)),
                "Mnemonic derivation must fail closed for every phrase"
            );
        }
    }
}
