// Quantaureum Java SDK source, version 1.0.0.
package com.quantaureum.sdk.accounts;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Fail-closed tests for mnemonic-based account creation (GHSA-v5c2-h66v-2mw4).
 *
 * <p>The canonical Quantaureum mnemonic derivation is Dilithium3-based:
 * HKDF-SHA256 over the raw mnemonic bytes at path m/44'/1668'/0'/0/0, with the
 * address taken from the last 20 bytes of SHA3-256 over the 1952-byte public
 * key. The Java SDK is secp256k1-only and cannot reproduce that derivation, so
 * every mnemonic-based derivation entry point must throw
 * {@link UnsupportedOperationException} instead of silently returning an
 * address the node cannot spend from.</p>
 */
class AccountMnemonicFailClosedTest {

    /** The canonical public cross-SDK test mnemonic (BIP-39 test vector #1). */
    private static final String TEST_MNEMONIC =
        "abandon abandon abandon abandon abandon abandon "
            + "abandon abandon abandon abandon abandon about";

    @Test
    void fromMnemonicThrows() {
        UnsupportedOperationException ex =
            assertThrows(
                UnsupportedOperationException.class,
                () -> Account.fromMnemonic(TEST_MNEMONIC));
        assertTrue(ex.getMessage().contains("Dilithium3"));
        assertTrue(ex.getMessage().contains("m/44'/1668'/0'/0/0"));
    }

    @Test
    void fromMnemonicWithPathThrows() {
        assertThrows(
            UnsupportedOperationException.class,
            () -> Account.fromMnemonic(TEST_MNEMONIC, "m/44'/1668'/0'/0/7"));
    }

    @Test
    void fromMnemonicDoesNotLeakMnemonic() {
        UnsupportedOperationException ex =
            assertThrows(
                UnsupportedOperationException.class,
                () -> Account.fromMnemonic(TEST_MNEMONIC));
        assertTrue(!ex.getMessage().contains(TEST_MNEMONIC));
    }

    @Test
    void derivePrivateKeyThrows() {
        assertThrows(
            UnsupportedOperationException.class,
            () -> MnemonicUtils.derivePrivateKey(TEST_MNEMONIC));
        assertThrows(
            UnsupportedOperationException.class,
            () -> MnemonicUtils.derivePrivateKey(TEST_MNEMONIC, 0));
        assertThrows(
            UnsupportedOperationException.class,
            () -> MnemonicUtils.derivePrivateKey(TEST_MNEMONIC, "m/44'/1668'/0'/0/0"));
    }

    @Test
    void generateMnemonicStillWorks() {
        // Generating a BIP-39 phrase is still supported; only deriving keys
        // from it is fail-closed.
        String phrase = Account.generateMnemonic();
        assertTrue(MnemonicUtils.isValidMnemonic(phrase));
        assertTrue(phrase.split("\\s+").length == 12);
    }

    @Test
    void secp256k1AccountCreationIsFailClosed() {
        UnsupportedOperationException ex;

        ex = assertThrows(UnsupportedOperationException.class, Account::create);
        assertTrue(ex.getMessage().contains("Dilithium3"));
        assertTrue(ex.getMessage().contains("secp256k1"));

        ex = assertThrows(
            UnsupportedOperationException.class,
            () -> Account.create(new java.security.SecureRandom()));
        assertTrue(ex.getMessage().contains("Dilithium3"));

        ex = assertThrows(
            UnsupportedOperationException.class,
            () -> Account.fromPrivateKey(new byte[32]));
        assertTrue(ex.getMessage().contains("Dilithium3"));

        ex = assertThrows(
            UnsupportedOperationException.class,
            () -> Account.fromPrivateKeyHex(
                "0x0000000000000000000000000000000000000000000000000000000000000001"));
        assertTrue(ex.getMessage().contains("Dilithium3"));
    }
}
