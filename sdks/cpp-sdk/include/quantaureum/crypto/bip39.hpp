// Quantaureum C++ SDK source, version 1.0.0.
#pragma once

#include <string>
#include <vector>
#include <array>
#include <cstdint>

namespace quantaureum {
namespace crypto {

/**
 * @brief BIP-39 mnemonic phrase generation and validation
 *
 * Phrase generation, validation and entropy conversion remain available.
 * Seed derivation (mnemonicToSeed) fails closed: Quantaureum derives
 * Dilithium3 keys from the mnemonic via HKDF-SHA256, not a BIP-39/BIP-32
 * secp256k1 seed. Use the canonical Go SDK or the node's mnemonic2key tool.
 *
 * Reference: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
 */
class BIP39 {
public:
    /**
     * @brief Generate a new BIP-39 mnemonic phrase
     * @param wordCount Number of words (12, 15, 18, 21, or 24)
     * @return Space-separated mnemonic phrase
     * @throws std::invalid_argument if wordCount is invalid
     *
     * Entropy bits: 128, 160, 192, 224, or 256
     * Checksum bits: 4, 5, 6, 7, or 8
     */
    static std::string generateMnemonic(int wordCount = 12);

    /**
     * @brief Validate a BIP-39 mnemonic phrase
     * @param mnemonic Space-separated mnemonic phrase
     * @return true if mnemonic is valid (words exist and checksum matches)
     */
    static bool validateMnemonic(const std::string& mnemonic);

    /**
     * @brief Fail-closed: BIP-39 mnemonic-to-seed derivation is not supported
     * @param mnemonic Accepted for API compatibility; not used
     * @param passphrase Accepted for API compatibility; not used
     * @throws std::runtime_error always
     *
     * Quantaureum derives Dilithium3 keys via HKDF-SHA256 over the raw
     * mnemonic at m/44'/1668'/0'/0/0, which this secp256k1 SDK cannot
     * reproduce. Use the canonical Go SDK or the node's mnemonic2key tool.
     */
    static std::array<uint8_t, 64> mnemonicToSeed(
        const std::string& mnemonic,
        const std::string& passphrase = ""
    );

    /**
     * @brief Convert mnemonic to entropy
     * @param mnemonic Space-separated mnemonic phrase
     * @return Entropy bytes (16, 20, 24, 28, or 32 bytes)
     * @throws std::invalid_argument if mnemonic is invalid
     */
    static std::vector<uint8_t> mnemonicToEntropy(const std::string& mnemonic);

    /**
     * @brief Convert entropy to mnemonic
     * @param entropy Entropy bytes (16, 20, 24, 28, or 32 bytes)
     * @return Space-separated mnemonic phrase
     * @throws std::invalid_argument if entropy size is invalid
     */
    static std::string entropyToMnemonic(const std::vector<uint8_t>& entropy);

    /**
     * @brief Get word from wordlist by index
     * @param index Word index (0-2047)
     * @return Word from BIP-39 English wordlist
     * @throws std::out_of_range if index is invalid
     */
    static std::string getWord(size_t index);

    /**
     * @brief Find word index in wordlist
     * @param word Word to search for
     * @return Word index (0-2047) or -1 if not found
     */
    static int findWord(const std::string& word);

private:
    BIP39() = delete;

    // BIP-39 English wordlist (2048 words)
    static const char* const WORDLIST[2048];

    // Calculate checksum for entropy
    static uint8_t calculateChecksum(const std::vector<uint8_t>& entropy);
};

} // namespace crypto
} // namespace quantaureum
