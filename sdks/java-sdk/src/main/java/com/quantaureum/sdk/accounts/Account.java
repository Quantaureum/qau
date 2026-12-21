// Quantaureum Java SDK source, version 1.0.0.
package com.quantaureum.sdk.accounts;

import com.quantaureum.sdk.exceptions.SigningException;
import com.quantaureum.sdk.types.Address;
import com.quantaureum.sdk.types.Hash;
import com.quantaureum.sdk.types.SignedTransaction;
import com.quantaureum.sdk.types.TransactionRequest;
import com.quantaureum.sdk.utils.Hex;
import com.quantaureum.sdk.utils.Keccak256;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

// audit-fix JAVA-CRIT-2: Import Dilithium3 post-quantum signature support.
// The old code used only ECDSA (secp256k1) for all signing operations, which
// is vulnerable to quantum computer attacks via Shor's algorithm. Quantaureum
// requires Dilithium3 for quantum-resistant signatures. ECDSA is retained as
// a fallback for legacy/compatibility mode only.
import com.quantaureum.sdk.crypto.Dilithium3;
import com.quantaureum.sdk.crypto.Dilithium3Signature;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;

/**
 * Represents a blockchain account with signing capabilities.
 *
 * <p>Account creation is fail-closed: Quantaureum requires Dilithium3 keys
 * (address = last 20 bytes of SHA3-256 over the 1952-byte public key), so this
 * secp256k1-only SDK refuses to create secp256k1 accounts. Every static
 * creation entry point throws {@link UnsupportedOperationException}.</p>
 */
public class Account {

    private static final X9ECParameters CURVE_PARAMS = CustomNamedCurves.getByName("secp256k1");
    private static final ECDomainParameters CURVE = new ECDomainParameters(
        CURVE_PARAMS.getCurve(),
        CURVE_PARAMS.getG(),
        CURVE_PARAMS.getN(),
        CURVE_PARAMS.getH()
    );
    private static final BigInteger HALF_CURVE_ORDER = CURVE_PARAMS.getN().shiftRight(1);

    // Fail-closed message shared by all mnemonic-based entry points
    // (GHSA-v5c2-h66v-2mw4).
    private static final String MNEMONIC_UNSUPPORTED_MESSAGE =
        "Mnemonic derivation is not supported: the canonical Quantaureum "
            + "derivation is Dilithium3-based (HKDF-SHA256 over the raw mnemonic "
            + "at m/44'/1668'/0'/0/0), which this SDK cannot reproduce. Derive "
            + "the key with the canonical Go SDK or the node's mnemonic2key tool";

    // Fail-closed message for all secp256k1 account entry points.
    private static final String SECP256K1_UNSUPPORTED_MESSAGE =
        "secp256k1 accounts and signing are not supported: Quantaureum requires "
            + "Dilithium3 keys (address = last 20 bytes of SHA3-256 over the "
            + "1952-byte public key), so secp256k1 addresses and signatures are "
            + "unspendable. Use the canonical Go SDK or a Dilithium3-capable signer";

    private final byte[] privateKey;
    private final Address address;
    private final String mnemonic;

    private Account(byte[] privateKey, String mnemonic) {
        this.privateKey = privateKey.clone();
        this.address = deriveAddress(privateKey);
        this.mnemonic = mnemonic;
    }

    /**
     * Fail-closed: random secp256k1 account creation is not supported.
     *
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static Account create() {
        throw new UnsupportedOperationException(SECP256K1_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: random secp256k1 account creation is not supported.
     *
     * @param random accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static Account create(SecureRandom random) {
        throw new UnsupportedOperationException(SECP256K1_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: secp256k1 key import is not supported.
     *
     * @param privateKey accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static Account fromPrivateKey(byte[] privateKey) {
        throw new UnsupportedOperationException(SECP256K1_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: secp256k1 key import is not supported.
     *
     * @param hex accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static Account fromPrivateKeyHex(String hex) {
        throw new UnsupportedOperationException(SECP256K1_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: mnemonic-based account creation is not supported.
     *
     * <p>The canonical Quantaureum mnemonic derivation is post-quantum:
     * Dilithium3 keys are derived via HKDF-SHA256 over the raw mnemonic bytes
     * at path m/44'/1668'/0'/0/0, and the address is the last 20 bytes of
     * SHA3-256 over the 1952-byte public key. This SDK is secp256k1-only and
     * cannot reproduce that derivation, so it refuses to return an address the
     * node cannot spend from. (Previously this method silently derived
     * Ethereum-style secp256k1 keys, producing unspendable addresses.)</p>
     *
     * <p>To use a mnemonic with Quantaureum, derive the Dilithium3 key with the
     * canonical Go implementation (the go-sdk accounts package or the node's
     * mnemonic2key tool) and sign with a Dilithium3-capable signer.</p>
     *
     * @param mnemonic accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     */
    public static Account fromMnemonic(String mnemonic) {
        throw new UnsupportedOperationException(MNEMONIC_UNSUPPORTED_MESSAGE);
    }

    /**
     * Fail-closed: mnemonic-based account creation is not supported.
     *
     * @param mnemonic accepted for API compatibility; not used
     * @param path accepted for API compatibility; not used
     * @return never returns
     * @throws UnsupportedOperationException always
     * @see #fromMnemonic(String)
     */
    public static Account fromMnemonic(String mnemonic, String path) {
        throw new UnsupportedOperationException(MNEMONIC_UNSUPPORTED_MESSAGE);
    }

    /**
     * Generates a new 12-word mnemonic phrase.
     *
     * @return a new BIP-39 mnemonic phrase
     */
    public static String generateMnemonic() {
        return generateMnemonic(12);
    }

    /**
     * Generates a new mnemonic phrase with the specified word count.
     *
     * @param wordCount the number of words (12, 15, 18, 21, or 24)
     * @return a new BIP-39 mnemonic phrase
     */
    public static String generateMnemonic(int wordCount) {
        return MnemonicUtils.generateMnemonic(wordCount);
    }

    /**
     * Gets the account address.
     *
     * @return the address
     */
    public Address getAddress() {
        return address;
    }

    /**
     * Gets the private key bytes.
     *
     * @return a copy of the private key
     */
    public byte[] getPrivateKey() {
        return privateKey.clone();
    }

    /**
     * Gets the private key as a hex string.
     *
     * @return the hex-encoded private key with 0x prefix
     */
    public String getPrivateKeyHex() {
        return "0x" + Hex.toHexString(privateKey);
    }

    /**
     * Gets the mnemonic phrase if available.
     *
     * @return the mnemonic phrase
     */
    public Optional<String> getMnemonic() {
        return Optional.ofNullable(mnemonic);
    }

    /**
     * Signs a message.
     *
     * @param message the message to sign
     * @return the signature
     */
    public Signature signMessage(byte[] message) {
        if (message == null) {
            throw new IllegalArgumentException("Message cannot be null");
        }

        // audit-fix JAVA-CRIT-3: Changed prefix from "Ethereum Signed Message"
        // to "Quantaureum Signed Message" to match the blockchain's identity.
        // Using Ethereum's prefix meant signatures were interchangeable with
        // Ethereum wallets, enabling cross-chain replay attacks.
        byte[] prefix = ("\u0019Quantaureum Signed Message:\n" + message.length).getBytes();
        byte[] prefixedMessage = new byte[prefix.length + message.length];
        System.arraycopy(prefix, 0, prefixedMessage, 0, prefix.length);
        System.arraycopy(message, 0, prefixedMessage, prefix.length, message.length);

        byte[] hash = Keccak256.hash(prefixedMessage);
        return signHash(hash);
    }

    /**
     * Signs a hash directly (without message prefix).
     *
     * @param hash the 32-byte hash to sign
     * @return the signature
     */
    public Signature signHash(byte[] hash) {
        if (hash == null || hash.length != 32) {
            throw new IllegalArgumentException("Hash must be 32 bytes");
        }

        try {
            ECDSASigner signer = new ECDSASigner();
            ECPrivateKeyParameters privKey = new ECPrivateKeyParameters(
                new BigInteger(1, privateKey), CURVE);
            signer.init(true, privKey);

            BigInteger[] signature = signer.generateSignature(hash);
            BigInteger r = signature[0];
            BigInteger s = signature[1];

            // Ensure low S value (EIP-2)
            if (s.compareTo(HALF_CURVE_ORDER) > 0) {
                s = CURVE.getN().subtract(s);
            }

            // Calculate recovery id
            int recId = -1;
            for (int i = 0; i < 4; i++) {
                Address recovered = recoverAddress(hash, r, s, i);
                if (recovered != null && recovered.equals(address)) {
                    recId = i;
                    break;
                }
            }

            if (recId == -1) {
                throw new SigningException("Could not determine recovery id");
            }

            return new Signature(
                bigIntegerToBytes(r, 32),
                bigIntegerToBytes(s, 32),
                recId + 27
            );
        } catch (Exception e) {
            throw new SigningException("Failed to sign hash", e);
        }
    }

    /**
     * Signs a transaction.
     *
     * @param tx the transaction request
     * @param chainId the chain ID
     * @return the signed transaction
     */
    public SignedTransaction signTransaction(TransactionRequest tx, BigInteger chainId) {
        if (tx == null) {
            throw new IllegalArgumentException("Transaction cannot be null");
        }
        if (chainId == null) {
            throw new IllegalArgumentException("Chain ID cannot be null");
        }

        return SignedTransaction.sign(tx, this, chainId);
    }

    /**
     * Signs a hash using Dilithium3 post-quantum signature algorithm.
     *
     * <p>audit-fix JAVA-CRIT-2: Added Dilithium3 signing method for quantum-
     * resistant signatures. ECDSA (secp256k1) is vulnerable to quantum attacks
     * via Shor's algorithm. All new Quantaureum transactions should use
     * Dilithium3 signatures for forward-looking quantum security.</p>
     *
     * @param hash the 32-byte hash to sign
     * @return the Dilithium3 signature
     * @throws SigningException if signing fails
     */
    public Dilithium3Signature signHashDilithium3(byte[] hash) {
        if (hash == null || hash.length != 32) {
            throw new IllegalArgumentException("Hash must be 32 bytes");
        }
        try {
            return Dilithium3.sign(hash, this.privateKey);
        } catch (Exception e) {
            throw new SigningException("Failed to sign with Dilithium3", e);
        }
    }

    /**
     * Signs a message using Dilithium3 post-quantum signature algorithm.
     *
     * @param message the message to sign
     * @return the Dilithium3 signature
     * @throws SigningException if signing fails
     */
    public Dilithium3Signature signMessageDilithium3(byte[] message) {
        if (message == null) {
            throw new IllegalArgumentException("Message cannot be null");
        }
        byte[] prefix = ("\u0019Quantaureum Signed Message:\n" + message.length).getBytes();
        byte[] prefixedMessage = new byte[prefix.length + message.length];
        System.arraycopy(prefix, 0, prefixedMessage, 0, prefix.length);
        System.arraycopy(message, 0, prefixedMessage, prefix.length, message.length);

        byte[] hash = Keccak256.hash(prefixedMessage);
        return signHashDilithium3(hash);
    }

    private static Address deriveAddress(byte[] privateKey) {
        ECPoint pubPoint = new FixedPointCombMultiplier()
            .multiply(CURVE.getG(), new BigInteger(1, privateKey));
        byte[] pubBytes = pubPoint.getEncoded(false);

        // Remove the 0x04 prefix
        byte[] pubKeyBytes = Arrays.copyOfRange(pubBytes, 1, pubBytes.length);

        // Keccak256 hash and take last 20 bytes
        byte[] hash = Keccak256.hash(pubKeyBytes);
        byte[] addressBytes = Arrays.copyOfRange(hash, 12, 32);

        return Address.fromBytes(addressBytes);
    }

    private Address recoverAddress(byte[] hash, BigInteger r, BigInteger s, int recId) {
        try {
            BigInteger n = CURVE.getN();
            BigInteger i = BigInteger.valueOf((long) recId / 2);
            BigInteger x = r.add(i.multiply(n));

            if (x.compareTo(CURVE_PARAMS.getCurve().getField().getCharacteristic()) >= 0) {
                return null;
            }

            ECPoint R = decompressKey(x, (recId & 1) == 1);
            if (!R.multiply(n).isInfinity()) {
                return null;
            }

            BigInteger e = new BigInteger(1, hash);
            BigInteger eInv = BigInteger.ZERO.subtract(e).mod(n);
            BigInteger rInv = r.modInverse(n);
            BigInteger srInv = rInv.multiply(s).mod(n);
            BigInteger eInvrInv = rInv.multiply(eInv).mod(n);

            ECPoint q = CURVE.getG().multiply(eInvrInv).add(R.multiply(srInv));
            byte[] pubBytes = q.getEncoded(false);
            byte[] pubKeyBytes = Arrays.copyOfRange(pubBytes, 1, pubBytes.length);
            byte[] hashBytes = Keccak256.hash(pubKeyBytes);
            byte[] addressBytes = Arrays.copyOfRange(hashBytes, 12, 32);

            return Address.fromBytes(addressBytes);
        } catch (Exception e) {
            return null;
        }
    }

    private ECPoint decompressKey(BigInteger xBN, boolean yBit) {
        byte[] compEnc = new byte[33];
        compEnc[0] = (byte) (yBit ? 0x03 : 0x02);
        byte[] xBytes = bigIntegerToBytes(xBN, 32);
        System.arraycopy(xBytes, 0, compEnc, 1, 32);
        return CURVE.getCurve().decodePoint(compEnc);
    }

    private static byte[] bigIntegerToBytes(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        if (bytes.length == length) {
            return bytes;
        }

        byte[] result = new byte[length];
        if (bytes.length > length) {
            System.arraycopy(bytes, bytes.length - length, result, 0, length);
        } else {
            System.arraycopy(bytes, 0, result, length - bytes.length, bytes.length);
        }
        return result;
    }
}
