// Quantaureum C++ SDK test, version 1.0.0.
//
// Fail-closed mnemonic derivation tests (GHSA-v5c2-h66v-2mw4).
//
// Account::fromMnemonic must never derive a secp256k1 key from a mnemonic:
// the canonical Quantaureum derivation is post-quantum (Dilithium3 via
// HKDF-SHA256 over the raw mnemonic at m/44'/1668'/0'/0/0), and an
// Ethereum-style secp256k1 address produced here would be permanently
// unspendable on the node. The method must therefore always throw.
//
// Build modes:
//  - Standalone (no test framework required) is the RELIABLE mode today:
//      g++ -std=c++17 -DQUANTAUREUM_MNEMONIC_TEST_STANDALONE \
//          -Iinclude -Ithird_party tests/test_account_mnemonic_fail_closed.cpp \
//          <library objects or sources> -o mnemonic_fail_closed_test
//  - CMake (BUILD_TESTS=ON): registered in CMakeLists.txt, but that target is
//    currently broken (12 of the 13 registered legacy test files were never
//    committed); use the standalone build until the legacy tests land.

#include "quantaureum/account.hpp"

#include <functional>
#include <stdexcept>
#include <string>

using quantaureum::Account;

namespace {

// Canonical public cross-SDK test mnemonic (BIP-39 test vector #1). Public
// fixture, not secret material.
const char* kTestMnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon about";

const char* kCanonicalPath = "m/44'/1668'/0'/0/0";

/// Runs fn and captures the message of the std::runtime_error the contract
/// requires (account.hpp documents "@throws std::runtime_error always").
/// Returns false when fn does not throw, or throws a different type.
bool throwsRuntimeError(const std::function<void()>& fn,
                        std::string* captured = nullptr) {
    try {
        fn();
    } catch (const std::runtime_error& e) {
        if (captured != nullptr) {
            *captured = e.what();
        }
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

/// Shared assertions for both call forms of Account::fromMnemonic.
/// Returns an empty string on success, or a failure description.
std::string exerciseFromMnemonic(const std::function<void()>& call) {
    std::string message;
    if (!throwsRuntimeError(call, &message)) {
        if (message.empty()) {
            return "fromMnemonic did not throw std::runtime_error";
        }
        return "fromMnemonic threw a non-runtime_error exception: " + message;
    }
    if (message.find("Mnemonic derivation is not supported") ==
        std::string::npos) {
        return "error message missing fail-closed wording: " + message;
    }
    if (message.find("Dilithium3") == std::string::npos) {
        return "error message does not mention Dilithium3: " + message;
    }
    if (message.find("m/44'/1668'/0'/0/0") == std::string::npos) {
        return "error message does not mention the canonical path: " + message;
    }
    // The fail-closed message must be static: it must never echo the
    // mnemonic phrase back (error strings can end up in logs).
    if (message.find(kTestMnemonic) != std::string::npos) {
        return "error message echoes the mnemonic input: " + message;
    }
    return "";
}

}  // namespace

#ifndef QUANTAUREUM_MNEMONIC_TEST_STANDALONE

#include <gtest/gtest.h>

TEST(AccountMnemonicFailClosed, FromMnemonicDefaultPathAlwaysThrows) {
    EXPECT_EQ(exerciseFromMnemonic([] {
                  Account::fromMnemonic(kTestMnemonic);
              }),
              "");
}

TEST(AccountMnemonicFailClosed, FromMnemonicExplicitPathAlwaysThrows) {
    EXPECT_EQ(exerciseFromMnemonic([] {
                  Account::fromMnemonic(kTestMnemonic, kCanonicalPath);
              }),
              "");
}

TEST(AccountMnemonicFailClosed, FromMnemonicAnyPathThrows) {
    EXPECT_EQ(exerciseFromMnemonic([] {
                  Account::fromMnemonic(kTestMnemonic, "m/44'/60'/0'/0/0");
              }),
              "");
}

#else  // QUANTAUREUM_MNEMONIC_TEST_STANDALONE

#include <cstdio>

int main() {
    struct Case {
        const char* name;
        std::function<void()> call;
    };
    const Case cases[] = {
        {"default_path", [] { Account::fromMnemonic(kTestMnemonic); }},
        {"explicit_canonical_path",
         [] { Account::fromMnemonic(kTestMnemonic, kCanonicalPath); }},
        {"ethereum_style_path",
         [] { Account::fromMnemonic(kTestMnemonic, "m/44'/60'/0'/0/0"); }},
    };

    int failures = 0;
    for (const Case& c : cases) {
        const std::string err = exerciseFromMnemonic(c.call);
        if (err.empty()) {
            std::printf("[  PASSED  ] %s\n", c.name);
        } else {
            std::printf("[  FAILED  ] %s: %s\n", c.name, err.c_str());
            ++failures;
        }
    }
    std::printf("%d test(s), %d failure(s)\n", 3, failures);
    return failures == 0 ? 0 : 1;
}

#endif  // QUANTAUREUM_MNEMONIC_TEST_STANDALONE
