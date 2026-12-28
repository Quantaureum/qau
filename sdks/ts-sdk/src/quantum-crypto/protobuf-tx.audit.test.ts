// Quantaureum TypeScript SDK source, version 1.0.0.
import { describe, expect, it } from 'vitest';
import { sha3_256 } from '@noble/hashes/sha3';
import { buildProtobufTransaction, computeSigningHash, type SdkTxParams } from './protobuf-tx';
import { Wallet } from '../signers/Wallet';
import { fromHex } from '../utils/hex';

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


// 2026-12-28 external audit regression: signTransaction must normalize numeric
// fields at runtime, because plain-JS callers can pass decimal strings.
function readVarintQ(buf: Uint8Array, pos: number): { value: bigint; next: number } {
  let value = 0n;
  let shift = 0n;
  while (pos < buf.length) {
    const b = buf[pos++]!;
    value |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value, next: pos };
    shift += 7n;
  }
  throw new Error('truncated varint');
}

function readFieldsQ(tx: Uint8Array): Map<number, Uint8Array[]> {
  const fields = new Map<number, Uint8Array[]>();
  let pos = 0;
  while (pos < tx.length) {
    const tag = readVarintQ(tx, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    let value: Uint8Array;
    if (wire === 0) {
      const v = readVarintQ(tx, pos);
      pos = v.next;
      let hex = v.value.toString(16);
      if (hex.length % 2 !== 0) hex = '0' + hex;
      value = fromHex(hex);
    } else if (wire === 2) {
      const len = readVarintQ(tx, pos);
      pos = len.next;
      const n = Number(len.value);
      value = tx.slice(pos, pos + n);
      pos += n;
    } else {
      throw new Error('unexpected wire type ' + wire);
    }
    const list = fields.get(field) ?? [];
    list.push(value);
    fields.set(field, list);
  }
  return fields;
}

describe('Wallet.signTransaction quantity normalization', () => {
  const TEST_MNEMONIC =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

  it('encodes string, number and bigint value fields identically as decimal', async () => {
    const wallet = await Wallet.fromMnemonic(TEST_MNEMONIC);
    try {
      const to = '0x' + '11'.repeat(20);
      for (const value of [1000n, 1000, '1000', '0x3e8'] as unknown[]) {
        const signed = await wallet.signTransaction({ to, value, gasLimit: '21000' } as never);
        const fields = readFieldsQ(fromHex(signed));
        expect(Array.from(fields.get(6)?.[0] ?? [])).toEqual([0x03, 0xe8]);
        expect(Array.from(fields.get(7)?.[0] ?? [])).toEqual([0x52, 0x08]);
      }
    } finally {
      wallet.destroy();
    }
  });

  it('rejects negative, fractional and malformed quantities', async () => {
    const wallet = await Wallet.fromMnemonic(TEST_MNEMONIC);
    try {
      for (const value of [-1, -1n, 1.5, '1.5', '1e3', 'abc', ''] as unknown[]) {
        await expect(
          wallet.signTransaction({ to: '0x' + '11'.repeat(20), value } as never),
        ).rejects.toThrow(/Invalid "value" quantity/);
      }
    } finally {
      wallet.destroy();
    }
  });
});

describe('buildProtobufTransaction quantity normalization', () => {
  it('treats decimal strings as decimal instead of hex', () => {
    const params: SdkTxParams = {
      txType: 0,
      nonce: '7' as unknown as number,
      from: '11'.repeat(20),
      to: '22'.repeat(20),
      value: '1000',
      gasLimit: '21000',
      gasPrice: '0x10',
      data: '',
      chainId: '1668' as unknown as number,
    };
    const fields = readFieldsQ(buildProtobufTransaction(params));
    expect(Array.from(fields.get(6)?.[0] ?? [])).toEqual([0x03, 0xe8]);
    expect(Array.from(fields.get(7)?.[0] ?? [])).toEqual([0x52, 0x08]);
    expect(Array.from(fields.get(8)?.[0] ?? [])).toEqual([0x10]);
  });

  it('rejects malformed direct quantities', () => {
    const params: SdkTxParams = {
      txType: 0,
      nonce: 0,
      from: '11'.repeat(20),
      to: '22'.repeat(20),
      value: '1e3',
      gasLimit: '0x5208',
      gasPrice: '0x1',
      data: '',
      chainId: 1668,
    };
    expect(() => buildProtobufTransaction(params)).toThrow(/Invalid "value" quantity/);
  });
});
