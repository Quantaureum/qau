// Quantaureum Java SDK source, version 1.0.0.
package com.quantaureum.sdk.accounts;

import java.security.SecureRandom;

/**
 * Utility class for BIP-39 mnemonic operations.
 *
 * <p>Mnemonic phrase generation and validation are supported. Mnemonic-based
 * key derivation is fail-closed: the canonical Quantaureum derivation is
 * Dilithium3-based (HKDF-SHA256 over the raw mnemonic at m/44'/1668'/0'/0/0),
 * which this secp256k1 SDK cannot reproduce. See {@link #derivePrivateKey(String)}.</p>
 */
public final class MnemonicUtils {

    // Fail-closed message shared by all derivation entry points
    // (GHSA-v5c2-h66v-2mw4).
    private static final String MNEMONIC_UNSUPPORTED_MESSAGE =
        "Mnemonic derivation is not supported: the canonical Quantaureum "
            + "derivation is Dilithium3-based (HKDF-SHA256 over the raw mnemonic "
            + "at m/44'/1668'/0'/0/0), which this SDK cannot reproduce. Derive "
            + "the key with the canonical Go SDK or the node's mnemonic2key tool, "
            + "then import it with Account.fromPrivateKeyHex";

    private MnemonicUtils() {
        // Utility class, no instantiation
    }

    /**
     * Generates a new mnemonic phrase.
     *
     * @param wordCount the number of words (12, 15, 18, 21, or 24)
     * @return the mnemonic phrase
     */
    public static String generateMnemonic(int wordCount) {
        int entropyBits;
        switch (wordCount) {
            case 12:
                entropyBits = 128;
                break;
            case 15:
                entropyBits = 160;
                break;
            case 18:
                entropyBits = 192;
                break;
            case 21:
                entropyBits = 224;
                break;
            case 24:
                entropyBits = 256;
                break;
            default:
                throw new IllegalArgumentException(
                    "Word count must be 12, 15, 18, 21, or 24, got " + wordCount);
        }

        byte[] entropy = new byte[entropyBits / 8];
        new SecureRandom().nextBytes(entropy);

        return org.web3j.crypto.MnemonicUtils.generateMnemonic(entropy);
    }

    /**
     * Validates a mnemonic phrase.
     *
     * @param mnemonic the mnemonic to validate
     * @return true if valid
     */
    public static boolean isValidMnemonic(String mnemonic) {
        if (mnemonic == null || mnemonic.trim().isEmpty()) {
            return false;
        }

        try {
            org.web3j.crypto.MnemonicUtils.validateMnemonic(mnemonic);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Fail-closed: mnemonic-based key derivation is not supported.
     *
     * <p>The canonical Quantaureum mnemonic derivation is post-quantum:
     * Dilithium3 keys are derived via HKDF-SHA256 over the raw mnemonic bytes
     * at path m/44'/1668'/0'/0/0, and the address is the last 20 bytes of
     * SHA3-256 over the 1952-byte public key. This SDK is secp256k1-only and
     * cannot reproduce that derivation, so it refuses to return a key the node
     * cannot spend from. (Previously this method silently derived
     * Ethereum-style secp256k1 keys, producing unspendable addresses.)</p>
     *
     * @param mnemonic accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static byte[] derivePrivateKey(String mnemonic) {
        throw new UnsupportedOperationException(MNEMONIC_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: mnemonic-based key derivation is not supported.
     *
     * @param mnemonic accepted for API compatibility; not used
     * @param accountIndex accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     * @see #derivePrivateKey(String)
     */
    public static byte[] derivePrivateKey(String mnemonic, int accountIndex) {
        throw new UnsupportedOperationException(MNEMONIC_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: mnemonic-based key derivation is not supported.
     *
     * @param mnemonic accepted for API compatibility; not used
     * @param path accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     * @see #derivePrivateKey(String)
     */
    public static byte[] derivePrivateKey(String mnemonic, String path) {
        throw new UnsupportedOperationException(MNEMONIC_UNSUPPORTED_MESSAGE);
    }
}
