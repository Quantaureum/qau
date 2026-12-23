// Quantaureum C++ SDK source, version 1.0.0.
#pragma once

#include <string>
#include <vector>
#include <array>
#include <cstdint>

namespace quantaureum {
namespace crypto {

/**
 * @brief BIP-32 Hierarchical Deterministic (HD) wallet API (fail-closed)
 *
 * Quantaureum requires Dilithium3 keys, not secp256k1/BIP-32 keys. Every key
 * derivation and key-extraction entry point below throws std::runtime_error
 * with a static message pointing at the canonical Go SDK / Dilithium3-capable
 * signer. Path parsing remains available as a pure helper.
 *
 * Reference: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
 */
class BIP32 {
public:
    /**
     * @brief Extended key (contains private or public key + chain code)
     */
    struct ExtendedKey {
        std::array<uint8_t, 32> key;        // Private or public key
        std::array<uint8_t, 32> chainCode;  // Chain code for derivation
        uint32_t depth;                      // Depth in tree (0 for master)
        uint32_t childNumber;                // Child number (0 for master)
        std::array<uint8_t, 4> fingerprint;  // Parent key fingerprint
        bool isPrivate;                      // true if private key

        ExtendedKey() : depth(0), childNumber(0), isPrivate(true) {
            key.fill(0);
            chainCode.fill(0);
            fingerprint.fill(0);
        }
    };

    /**
     * @brief Fail-closed: BIP-32 secp256k1 key derivation is not supported
     * @param seed Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static ExtendedKey deriveMasterKey(const std::array<uint8_t, 64>& seed);

    /**
     * @brief Fail-closed: BIP-32 secp256k1 key derivation is not supported
     * @param parent Accepted for API compatibility; not used
     * @param index Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static ExtendedKey deriveChild(const ExtendedKey& parent, uint32_t index);

    /**
     * @brief Fail-closed: BIP-32 secp256k1 key derivation is not supported
     * @param master Accepted for API compatibility; not used
     * @param path Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static ExtendedKey derivePath(const ExtendedKey& master, const std::string& path);

    /**
     * @brief Fail-closed: secp256k1 key extraction is not supported
     * @param extKey Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static std::array<uint8_t, 64> getPublicKey(const ExtendedKey& extKey);

    /**
     * @brief Fail-closed: secp256k1 key extraction is not supported
     * @param extKey Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static std::array<uint8_t, 32> getPrivateKey(const ExtendedKey& extKey);

    /**
     * @brief Fail-closed: secp256k1 extended-key serialization is not supported
     * @param extKey Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static std::string serializeKey(const ExtendedKey& extKey);

    /**
     * @brief Fail-closed: secp256k1 extended-key deserialization is not supported
     * @param serialized Accepted for API compatibility; not used
     * @throws std::runtime_error always
     */
    static ExtendedKey deserializeKey(const std::string& serialized);

    /**
     * @brief Parse derivation path
     * @param path Derivation path string
     * @return Vector of child indices
     * @throws std::invalid_argument if path is invalid
     */
    static std::vector<uint32_t> parsePath(const std::string& path);

    // Constants
    static constexpr uint32_t HARDENED_OFFSET = 0x80000000;

private:
    BIP32() = delete;

    // HMAC-SHA512 for key derivation
    static std::array<uint8_t, 64> hmacSha512(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& data
    );
};

} // namespace crypto
} // namespace quantaureum
