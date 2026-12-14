// Quantaureum TypeScript SDK test, version 1.0.0.
/**
 * Coin-type gate tests for mnemonic derivation paths (GHSA-v5c2-h66v-2mw4
 * follow-up). The canonical Quantaureum derivation mandates coin type 1668;
 * the gate mirrors the Go SDK reference implementation
 * (sdks/go-sdk/accounts/mnemonic.go, validateDerivationPath) and rejects any
 * other coin type before key derivation. Non-1668 paths would derive keys in
 * another chain's namespace, which can leak private key material across
 * chains (DERIVATION.md section 6.5).
 *
 * @module quantum-crypto/dilithium3.path-gate.test
 */

import { describe, expect, it } from 'vitest';
import { Dilithium3 } from './dilithium3';

// Public BIP-39 test vector mnemonic; must never hold funds.
const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

describe('Dilithium3 derivation path coin-type gate', () => {
  it('rejects the Ethereum coin type 60', async () => {
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(TEST_MNEMONIC, "m/44'/60'/0'/0/0"),
    ).rejects.toThrow(/expected 1668 \(Quantaureum\), got 60/);
  });

  it('rejects any foreign coin type with a Go-style message', async () => {
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(TEST_MNEMONIC, "m/44'/1'/0'/0/0"),
    ).rejects.toThrow(/expected 1668 \(Quantaureum\), got 1/);
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(
        TEST_MNEMONIC,
        "m/44'/9000'/0'/0/0",
      ),
    ).rejects.toThrow(/Using wrong coin type may compromise security/);
  });

  it('rejects coin type 0 and out-of-range coin types', async () => {
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(TEST_MNEMONIC, "m/44'/0'/0'/0/0"),
    ).rejects.toThrow(/Invalid coin type in derivation path/);
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(
        TEST_MNEMONIC,
        "m/44'/99999999999'/0'/0/0",
      ),
    ).rejects.toThrow(/Invalid coin type in derivation path/);
  });

  it('rejects non-BIP-44 prefixes and too-short paths', async () => {
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(TEST_MNEMONIC, "m/1'/1668'/0'/0/0"),
    ).rejects.toThrow(/must start with m\/44'/);
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(TEST_MNEMONIC, "m/44'/1668'"),
    ).rejects.toThrow(/must have at least m\/purpose'\/coin'\/account'/);
  });

  it('rejects foreign coin types on the bytes-level API too', async () => {
    const bytes = new TextEncoder().encode(TEST_MNEMONIC);
    try {
      await expect(
        Dilithium3.generateKeyPairFromMnemonicBytes(bytes, "m/44'/60'/0'/0/0"),
      ).rejects.toThrow(/expected 1668 \(Quantaureum\), got 60/);
    } finally {
      bytes.fill(0);
    }
  });

  it('gates the public mnemonicToSeedFromBytes primitive too', async () => {
    // R2 follow-up: mnemonicToSeedFromBytes is public, so without its own
    // gate it would be a complete bypass of the generate* coin-type check.
    const bytes = new TextEncoder().encode(TEST_MNEMONIC);
    try {
      await expect(
        Dilithium3.mnemonicToSeedFromBytes(bytes, "m/44'/60'/0'/0/0"),
      ).rejects.toThrow(/expected 1668 \(Quantaureum\), got 60/);
    } finally {
      bytes.fill(0);
    }
  });

  it("rejects signed coin types like '+1668' (Go Sscanf parity)", async () => {
    await expect(
      Dilithium3.generateKeyPairFromMnemonic(
        TEST_MNEMONIC,
        "m/44'/+1668'/0'/0/0",
      ),
    ).rejects.toThrow(/Invalid coin type in derivation path/);
  });

  it('still derives with coin type 1668 at any account/index level (Go parity)', async () => {
    // The gate restricts the coin type only, mirroring the Go SDK: account,
    // change and index levels remain caller-chosen. This requires a working
    // WASM module, which the vectors test also relies on.
    const keyPair = await Dilithium3.generateKeyPairFromMnemonic(
      TEST_MNEMONIC,
      "m/44'/1668'/0'/0/7",
    );
    expect(keyPair.address).toMatch(/^0x[0-9a-f]{40}$/);
    expect(keyPair.publicKey.length).toBe(1952);
  });
});
