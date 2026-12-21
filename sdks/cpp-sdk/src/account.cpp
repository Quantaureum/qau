// Quantaureum C++ SDK source, version 1.0.0.
#include "quantaureum/account.hpp"
#include "quantaureum/utils/hex.hpp"
#include "quantaureum/utils/keccak256.hpp"
#include "quantaureum/utils/secure_random.hpp"
#include "quantaureum/types/transaction.hpp"
#include "quantaureum/crypto/ecdsa.hpp"
#include "quantaureum/crypto/bip39.hpp"
#include <stdexcept>
#include <cstring>

namespace quantaureum {

// Signature implementation
std::string Signature::toHex() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(65);
    bytes.insert(bytes.end(), r.begin(), r.end());
    bytes.insert(bytes.end(), s.begin(), s.end());
    bytes.push_back(v);
    return Hex::toHexString(bytes);
}

Signature Signature::fromHex(const std::string& hex) {
    auto bytes = Hex::toBytes(hex);
    if (bytes.size() != 65) {
        throw std::invalid_argument("Invalid signature length: expected 65 bytes");
    }

    Signature sig;
    std::copy(bytes.begin(), bytes.begin() + 32, sig.r.begin());
    std::copy(bytes.begin() + 32, bytes.begin() + 64, sig.s.begin());
    sig.v = bytes[64];
    return sig;
}

std::vector<uint8_t> Signature::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(65);
    bytes.insert(bytes.end(), r.begin(), r.end());
    bytes.insert(bytes.end(), s.begin(), s.end());
    bytes.push_back(v);
    return bytes;
}

namespace {

const char* kSecp256k1NotSupported =
    "secp256k1 accounts and signing are not supported: Quantaureum requires "
    "Dilithium3 keys (address = last 20 bytes of SHA3-256 over the 1952-byte "
    "public key), so secp256k1 addresses and signatures are unspendable. Use "
    "the canonical Go SDK or a Dilithium3-capable signer";

}  // namespace

Account Account::create() {
    // Fail-closed: this SDK only implements secp256k1, which Quantaureum does
    // not accept. Returning a secp256k1 account would hand out an address the
    // node can never spend from.
    throw std::runtime_error(kSecp256k1NotSupported);
}

Account Account::fromPrivateKey(const std::array<uint8_t, 32>& privateKey) {
    (void)privateKey;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Account Account::fromPrivateKeyHex(const std::string& hex) {
    (void)hex;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Account Account::fromMnemonic(const std::string& mnemonic, const std::string& path) {
    // Fail-closed by design (GHSA-v5c2-h66v-2mw4): the canonical Quantaureum
    // mnemonic derivation is post-quantum — Dilithium3 keys are derived via
    // HKDF-SHA256 over the raw mnemonic bytes at path m/44'/1668'/0'/0/0, and
    // the address is the last 20 bytes of SHA3-256 over the 1952-byte public
    // key. This SDK is secp256k1-only and cannot reproduce that derivation, so
    // it refuses to return an address the node cannot spend from. (Previously
    // this method silently derived Ethereum-style secp256k1 keys, producing
    // unspendable addresses.)
    //
    // To use a mnemonic with Quantaureum, derive the Dilithium3 key with the
    // canonical Go implementation (the go-sdk accounts package or the node's
    // mnemonic2key tool) and sign with a Dilithium3-capable signer; this SDK
    // cannot import secp256k1 keys because they are unspendable on-chain.
    (void)mnemonic;
    (void)path;
    throw std::runtime_error(
        "Mnemonic derivation is not supported: the canonical Quantaureum "
        "derivation is Dilithium3-based (HKDF-SHA256 over the raw mnemonic "
        "at m/44'/1668'/0'/0/0), which this SDK cannot reproduce. Derive "
        "the key with the canonical Go SDK or the node's mnemonic2key tool");
}

std::string Account::generateMnemonic(int words) {
    // audit-fix CPP-CRIT-2: Use proper BIP-39 mnemonic generation via
    // crypto::BIP39::generateMnemonic() instead of a 32-word mini-wordlist.
    // The old code used only 32 words (vs BIP-39's 2048), reducing entropy
    // from 128 bits to ~60 bits for 12 words — trivially brute-forceable.
    return crypto::BIP39::generateMnemonic(words);
}

Address Account::getAddress() const {
    return address_;
}

std::array<uint8_t, 32> Account::getPrivateKey() const {
    return privateKey_.toArray();
}

std::string Account::getPrivateKeyHex() const {
    return Hex::toHexString(privateKey_.toArray());
}

std::array<uint8_t, 64> Account::getPublicKey() const {
    return publicKey_;
}

std::optional<std::string> Account::getMnemonic() const {
    return mnemonic_;
}


void Account::derivePublicKeyAndAddress() {
    // audit-fix CPP-CRIT-3: Use real ECDSA public key derivation via
    // crypto::ECDSA::derivePublicKey() instead of hashing the private key.
    // The old code produced a fake "public key" by hashing the private key
    // with Keccak256, which meant:
    //   1. The public key was NOT the real secp256k1 public key
    //   2. The address was NOT the real blockchain address
    //   3. Signature verification could never succeed against any real node
    auto privateKeyArray = privateKey_.toArray();
    publicKey_ = crypto::ECDSA::derivePublicKey(privateKeyArray);

    // Address is last 20 bytes of keccak256(uncompressed_public_key)
    // The uncompressed key is 0x04 || x || y (65 bytes), but we store
    // just the 64-byte x||y in publicKey_, so we prefix 0x04 before hashing.
    std::vector<uint8_t> pubKeyWithPrefix;
    pubKeyWithPrefix.reserve(65);
    pubKeyWithPrefix.push_back(0x04);
    pubKeyWithPrefix.insert(pubKeyWithPrefix.end(), publicKey_.begin(), publicKey_.end());

    Hash addrHash = Keccak256::hash(pubKeyWithPrefix);
    auto addrBytes = addrHash.toBytes();
    std::array<uint8_t, 20> addressBytes;
    std::copy(addrBytes.begin() + 12, addrBytes.end(), addressBytes.begin());
    address_ = Address::fromBytes(addressBytes);
}

Signature Account::signMessage(const std::string& message) const {
    (void)message;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Signature Account::signMessage(const std::vector<uint8_t>& message) const {
    (void)message;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Signature Account::signHash(const Hash& hash) const {
    (void)hash;
    throw std::runtime_error(kSecp256k1NotSupported);
}

SignedTransaction Account::signTransaction(const TransactionRequest& tx, uint64_t chainId) const {
    (void)tx;
    (void)chainId;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Address Account::recoverAddress(const std::string& message, const Signature& sig) {
    (void)message;
    (void)sig;
    throw std::runtime_error(kSecp256k1NotSupported);
}

Address Account::recoverAddressFromHash(const Hash& hash, const Signature& sig) {
    (void)hash;
    (void)sig;
    throw std::runtime_error(kSecp256k1NotSupported);
}

} // namespace quantaureum
