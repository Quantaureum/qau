// Quantaureum TypeScript SDK source, version 1.0.0.
import { describe, expect, it } from 'vitest';
import { sha3_256 } from '@noble/hashes/sha3';
import { buildProtobufTransaction, computeSigningHash, type SdkTxParams } from './protobuf-tx';

// Regression test for the 2026-12-15 audit finding: computeSigningHash omitted
// the node's "Quantaureum Transaction v1\0" domain separator, so TS-signed
// transactions were rejected by the node.
describe('computeSigningHash domain separation', () => {
  const params: SdkTxParams = {
    txType: 0,
    nonce: 1,
    from: '11'.repeat(20),
    to: '22'.repeat(20),
    value: '0x64',
    gasLimit: '0x5208',
    gasPrice: '0x1',
    data: '',
    chainId: 1668,
  };

  it('prepends the node domain separator before sha3-256', () => {
    const unsigned = buildProtobufTransaction(params);
    const separator = new TextEncoder().encode('Quantaureum Transaction v1\0');
    const prefixed = new Uint8Array(separator.length + unsigned.length);
    prefixed.set(separator, 0);
    prefixed.set(unsigned, separator.length);
    expect(Array.from(computeSigningHash(params))).toEqual(Array.from(sha3_256(prefixed)));
    expect(Array.from(computeSigningHash(params))).not.toEqual(Array.from(sha3_256(unsigned)));
  });
});
