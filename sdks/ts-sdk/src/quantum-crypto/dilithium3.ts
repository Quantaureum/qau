// Quantaureum TypeScript SDK source, version 1.0.0.
/**
 * Dilithium3 wrapper for the Quantaureum SDK.
 * @module signers/quantum-crypto/dilithium3
 *
 * R40-P0-02 (2026-08-03): the SDK ships a portable Dilithium3 binding that uses
 * the SAME circl-mode3 WASM binary the Quantaureum extension wallet uses
 * (`dilithium3-circl.wasm`, compiled in the wallet project from
 * cloudflare/circl/sign/dilithium/mode3 with `GOOS=js GOARCH=wasm`). The wrapper
 * mirrors the address-derivation, keygen, and signing semantics of the wallet's
 * `Dilithium3` class (same HKDF-SHA256 mnemonic→seed, same NIST SHA3-256
 * address derivation, same sign/verify argument contract) so a key pair
 * produced in the wallet will produce identical signatures in the SDK.
 *
 * Differences from the wallet implementation are intentionally minimal:
 *   - No Kyber768 / hybrid encryption (out of scope for a signing SDK).
 *   - No Chrome-extension integrity pinning; the SDK ships the wasm as a
 *     sibling binary asset alongside the compiled JS and loads it from disk
 *     (Node) or fetch (browser). Consumers MUST serve the wasm from a trusted
 *     origin so the `fetch` path is supply-chain-safe.
 *   - No private-key-to-hex export: same security stance as the wallet (JS
 *     strings can't be reliably zeroized). The public `exportPrivateKey()`
 *     method on the `Wallet` class returns hex for compatibility with existing
 *     keystore flows, but the Dilithium3 wrapper here deliberately does not
 *     expose a hex serializer for secret material — it works exclusively in
 *     `Uint8Array` so callers can `.fill(0)` after use.
 */

import { sha3_256 } from '@noble/hashes/sha3';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';

import type { QuantumKeyPair } from './types';
import { DILITHIUM3_PARAMS, loadQuantumWasmModule } from './wasm-loader';
import type { QuantumCryptoModule } from './wasm-types';

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex string: odd length (${clean.length})`);
  }
  if (!/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('Invalid hex string: contains non-hex characters');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Default BIP-44 HD path for Quantaureum. Coin type 1668 is the mainnet ChainID,
 * used consistently by the node (genesis), the wallet, and now the SDK. The
 * previous SDK default `m/44'/60'/0'/0/0` (Ethereum coin type 60) violated the
 * project cryptographic contract and is removed in R40-P0-02.
 */
export const DEFAULT_QUANTUM_HD_PATH = "m/44'/1668'/0'/0/0";

/** The only coin type Quantaureum allows (SLIP-44, equals the mainnet ChainID). */
const QUANTAUREUM_COIN_TYPE = 1668;

/**
 * Validates a BIP-44 derivation path for Quantaureum use. Semantics mirror the
 * Go SDK reference implementation (sdks/go-sdk/accounts/mnemonic.go,
 * validateDerivationPath): the path must start with m/44', must have at least
 * m/purpose'/coin'/account', the coin type must be in [1, 0x7FFFFFFF], and
 * that coin type MUST be 1668. Account/change/index levels are not restricted.
 *
 * A non-1668 coin type would derive keys in another chain's namespace, which
 * can leak private key material across chains (GHSA-v5c2-h66v-2mw4 follow-up;
 * the Go SDK rejects foreign coin types the same way). Throws Error with a
 * message in the same style as the Go implementation.
 */
function validateDerivationPath(path: string): void {
  if (!path.startsWith("m/44'/")) {
    throw new Error(
      `Invalid derivation path: must start with m/44' for BIP-44, got: ${path}`,
    );
  }
  const parts = path.split('/');
  if (parts.length < 4) {
    throw new Error(
      `Invalid derivation path: must have at least m/purpose'/coin'/account', got: ${path}`,
    );
  }
  const coinTypeStr = parts[2]!.replace(/'$/, '');
  // Digits-only pre-check before parseInt: Go's fmt.Sscanf("%d") into a
  // uint32 rejects signed inputs such as "+1668", so this gate must reject
  // them too. This check is deliberately stricter than Go: Sscanf also
  // accepts trailing garbage and whitespace ("1668abc", " 1668"), which TS
  // rejects here — fail-closed by design. The cross-SDK fork is documented
  // in sdks/DERIVATION.md.
  if (!/^[0-9]+$/.test(coinTypeStr)) {
    throw new Error(`Invalid coin type in derivation path: ${parts[2]}`);
  }
  const coinType = Number.parseInt(coinTypeStr, 10);
  if (!Number.isInteger(coinType) || coinType <= 0 || coinType > 0x7fffffff) {
    throw new Error(`Invalid coin type in derivation path: ${parts[2]}`);
  }
  if (coinType !== QUANTAUREUM_COIN_TYPE) {
    throw new Error(
      `Invalid coin type: expected ${QUANTAUREUM_COIN_TYPE} (Quantaureum), got ${coinType}. ` +
        'Using wrong coin type may compromise security by deriving keys for unintended chains',
    );
  }
}

export class Dilithium3 {
  static async generateKeyPair(seed?: Uint8Array): Promise<QuantumKeyPair> {
    const module = await this.module();
    const actualSeed = seed ?? module.randomBytes(DILITHIUM3_PARAMS.SEEDBYTES);
    try {
      const { publicKey, secretKey } = module.dilithium3_keypair_from_seed(actualSeed);
      return {
        publicKey,
        privateKey: secretKey,
        address: this.deriveAddress(publicKey),
      };
    } finally {
      if (!seed) {
        actualSeed.fill(0);
      }
    }
  }

  static async generateKeyPairFromMnemonic(
    mnemonic: string,
    hdPath: string = DEFAULT_QUANTUM_HD_PATH,
  ): Promise<QuantumKeyPair> {
    const mnemonicBytes = new TextEncoder().encode(mnemonic.trim());
    try {
      return await this.generateKeyPairFromMnemonicBytes(mnemonicBytes, hdPath);
    } finally {
      mnemonicBytes.fill(0);
    }
  }

  static async generateKeyPairFromMnemonicBytes(
    mnemonicBytes: Uint8Array,
    hdPath: string = DEFAULT_QUANTUM_HD_PATH,
  ): Promise<QuantumKeyPair> {
    const mnemonicStr = new TextDecoder().decode(mnemonicBytes);
    // Validate like the Go SDK reference implementation (full BIP-39 English
    // wordlist + checksum). Cross-SDK unification (GHSA-v5c2-h66v-2mw4):
    // heuristics that reject checksum-valid mnemonics would make the same
    // mnemonic produce an account in one SDK and an error in another.
    if (!validateMnemonic(mnemonicStr.trim(), wordlist)) {
      throw new Error('Invalid mnemonic: failed BIP-39 checksum or wordlist validation');
    }
    // Coin-type gate, mirroring the Go SDK (validateDerivationPath): only
    // coin type 1668 may be used. Non-1668 paths would derive keys in
    // another chain's namespace.
    validateDerivationPath(hdPath);
    const seed = await this.mnemonicToSeedFromBytes(mnemonicBytes, hdPath);
    try {
      return await this.generateKeyPair(seed);
    } finally {
      seed.fill(0);
    }
  }

  /**
   * Derive a 32-byte Dilithium3 seed from a mnemonic + HD path using
   * HKDF-SHA256 with the same length-prefixed domain separation string the
   * wallet uses (`quantaureum-dilithium3` salt, `dilithium3-seed-v1` info).
   * Keeping this IDENTICAL to the wallet is what guarantees a mnemonic
   * produces the same key pair in both contexts.
   */
  static async mnemonicToSeedFromBytes(
    mnemonicBytes: Uint8Array,
    hdPath: string,
  ): Promise<Uint8Array> {
    // This function is public: without a gate here, callers could bypass the
    // coin-type check enforced by the generate* entry points and derive an
    // off-spec seed with a foreign coin type (the Go equivalent primitive is
    // unexported, so the TS public surface must self-enforce).
    validateDerivationPath(hdPath);
    const pathBytes = new TextEncoder().encode(hdPath);
    const salt = new TextEncoder().encode('quantaureum-dilithium3');
    try {
      const mnemonicLen = new Uint8Array(4);
      new DataView(mnemonicLen.buffer).setUint32(0, mnemonicBytes.length, true);
      const pathLen = new Uint8Array(4);
      new DataView(pathLen.buffer).setUint32(0, pathBytes.length, true);

      const ikm = new Uint8Array([
        ...mnemonicLen,
        ...mnemonicBytes,
        ...pathLen,
        ...pathBytes,
      ]);
      try {
        return hkdf(
          sha256,
          ikm,
          salt,
          new TextEncoder().encode('dilithium3-seed-v1'),
          DILITHIUM3_PARAMS.SEEDBYTES,
        );
      } finally {
        ikm.fill(0);
      }
    } finally {
      pathBytes.fill(0);
    }
  }

  static async sign(privateKey: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
    if (privateKey.length !== DILITHIUM3_PARAMS.SECRETKEYBYTES) {
      throw new Error(
        `Invalid private key size: expected ${DILITHIUM3_PARAMS.SECRETKEYBYTES}, got ${privateKey.length}`,
      );
    }
    if (!message || message.length === 0) {
      throw new Error('Message must not be empty');
    }
    if (message.length > 1024 * 1024) {
      throw new Error(`Message too large: ${message.length} bytes (max 1MB)`);
    }
    const module = await this.module();
    return module.dilithium3_sign(message, privateKey);
  }

  static async verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    if (publicKey.length !== DILITHIUM3_PARAMS.PUBLICKEYBYTES) {
      throw new Error(
        `Invalid public key size: expected ${DILITHIUM3_PARAMS.PUBLICKEYBYTES}, got ${publicKey.length}`,
      );
    }
    if (signature.length !== DILITHIUM3_PARAMS.SIGNATUREBYTES) {
      throw new Error(
        `Invalid signature size: expected ${DILITHIUM3_PARAMS.SIGNATUREBYTES}, got ${signature.length}`,
      );
    }
    const module = await this.module();
    return module.dilithium3_verify(signature, message, publicKey);
  }

  /**
   * Match the node's address derivation: `sha3_256(publicKey)[12:32]`, returned
   * as `0x` + 40 lowercase hex chars. This MUST stay byte-identical with
   * `crypto/types.AddressFromPublicKeyE` and the wallet's `Dilithium3.deriveAddress`.
   */
  static deriveAddress(publicKey: Uint8Array): string {
    if (publicKey.length !== DILITHIUM3_PARAMS.PUBLICKEYBYTES) {
      throw new Error(
        `Invalid public key size for address derivation: expected ${DILITHIUM3_PARAMS.PUBLICKEYBYTES}, got ${publicKey.length}`,
      );
    }
    const hash = sha3_256(publicKey);
    const addressBytes = hash.slice(12, 32);
    return '0x' + bytesToHex(addressBytes);
  }

  static publicKeyToHex(publicKey: Uint8Array): string {
    return '0x' + bytesToHex(publicKey);
  }

  static hexToPublicKey(hex: string): Uint8Array {
    const bytes = hexToBytes(hex);
    if (bytes.length !== DILITHIUM3_PARAMS.PUBLICKEYBYTES) {
      throw new Error(
        `Invalid public key length: expected ${DILITHIUM3_PARAMS.PUBLICKEYBYTES} bytes, got ${bytes.length}`,
      );
    }
    return bytes;
  }

  static hexToPrivateKey(hex: string): Uint8Array {
    const bytes = hexToBytes(hex);
    if (bytes.length !== DILITHIUM3_PARAMS.SECRETKEYBYTES) {
      throw new Error(
        `Invalid private key length: expected ${DILITHIUM3_PARAMS.SECRETKEYBYTES} bytes, got ${bytes.length}`,
      );
    }
    return bytes;
  }

  static getPublicKeySize(): number {
    return DILITHIUM3_PARAMS.PUBLICKEYBYTES;
  }

  static getPrivateKeySize(): number {
    return DILITHIUM3_PARAMS.SECRETKEYBYTES;
  }

  static getSignatureSize(): number {
    return DILITHIUM3_PARAMS.SIGNATUREBYTES;
  }

  private static async module(): Promise<QuantumCryptoModule> {
    return loadQuantumWasmModule();
  }
}

export { DILITHIUM3_PARAMS } from './wasm-loader';
