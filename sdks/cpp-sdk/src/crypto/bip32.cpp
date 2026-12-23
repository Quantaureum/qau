// Quantaureum C++ SDK source, version 1.0.0.
#include "quantaureum/crypto/bip32.hpp"
#include <stdexcept>
#include <sstream>

namespace quantaureum {
namespace crypto {

namespace {

// Canonical Quantaureum accounts are Dilithium3-based (HKDF-SHA256 over the
// mnemonic at m/44'/1668'/0'/0/0), not BIP-32 secp256k1. Exposing BIP-32 key
// derivation would let callers produce secp256k1 keys/addresses that can
// never spend on-chain, so every key derivation/serialization entry point
// fails closed with a static message.
const char* const kBIP32NotSupported =
    "BIP-32 secp256k1 key derivation is not supported: Quantaureum requires "
    "Dilithium3 keys (address = last 20 bytes of SHA3-256 over the 1952-byte "
    "public key), so secp256k1 addresses and keys are unspendable. Use the "
    "canonical Go SDK (sdks/go-sdk) or a Dilithium3-capable signer";

}  // namespace

BIP32::ExtendedKey BIP32::deriveMasterKey(const std::array<uint8_t, 64>& seed) {
    (void)seed;
    throw std::runtime_error(kBIP32NotSupported);
}

BIP32::ExtendedKey BIP32::deriveChild(const ExtendedKey& parent, uint32_t index) {
    (void)parent;
    (void)index;
    throw std::runtime_error(kBIP32NotSupported);
}

BIP32::ExtendedKey BIP32::derivePath(const ExtendedKey& master, const std::string& path) {
    (void)master;
    (void)path;
    throw std::runtime_error(kBIP32NotSupported);
}

std::array<uint8_t, 64> BIP32::getPublicKey(const ExtendedKey& extKey) {
    (void)extKey;
    throw std::runtime_error(kBIP32NotSupported);
}

std::array<uint8_t, 32> BIP32::getPrivateKey(const ExtendedKey& extKey) {
    (void)extKey;
    throw std::runtime_error(kBIP32NotSupported);
}

std::string BIP32::serializeKey(const ExtendedKey& extKey) {
    (void)extKey;
    throw std::runtime_error(kBIP32NotSupported);
}

BIP32::ExtendedKey BIP32::deserializeKey(const std::string& serialized) {
    (void)serialized;
    throw std::runtime_error(kBIP32NotSupported);
}

std::vector<uint32_t> BIP32::parsePath(const std::string& path) {
    // Path parsing does not derive key material; keep it as a pure helper for
    // API compatibility while derivePath/deriveMasterKey/deriveChild throw.
    std::vector<uint32_t> indices;

    if (path.empty() || (path[0] != 'm' && path[0] != 'M')) {
        throw std::invalid_argument("Invalid derivation path: must start with 'm'");
    }

    std::istringstream iss(path.substr(1));
    std::string component;
    while (std::getline(iss, component, '/')) {
        if (component.empty()) continue;

        bool hardened = false;
        if (component.back() == '\'' || component.back() == 'h') {
            hardened = true;
            component.pop_back();
        }

        uint32_t index;
        try {
            index = static_cast<uint32_t>(std::stoul(component));
        } catch (...) {
            throw std::invalid_argument("Invalid path component: " + component);
        }

        if (hardened) {
            index += HARDENED_OFFSET;
        }
        indices.push_back(index);
    }
    return indices;
}

std::array<uint8_t, 64> BIP32::hmacSha512(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& data
) {
    (void)key;
    (void)data;
    throw std::runtime_error(kBIP32NotSupported);
}

}  // namespace crypto
}  // namespace quantaureum
