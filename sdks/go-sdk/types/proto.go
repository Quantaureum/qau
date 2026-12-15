// Quantaureum Go SDK source, version 1.0.0.
package types

import (
	"math/big"

	"github.com/quantaureum/qau/sdks/go-sdk/common"
	"golang.org/x/crypto/sha3"
)

// Wire-protocol transaction encoding compatible with the node's
// encoding.MarshalTransaction (proto.go / transaction.go). Audit 2026-12-15:
// the SDK previously signed and submitted EIP-155 RLP, but the node only
// accepts protobuf transactions signed over SHA3-256("Quantaureum Transaction
// v1\x00" || proto-without-signature).
var signingDomainSeparator = []byte("Quantaureum Transaction v1\x00")

// proto field numbers matching encoding/transaction.go
const (
	pfVersion   = 1
	pfType      = 2
	pfNonce     = 3
	pfFrom      = 4
	pfTo        = 5
	pfValue     = 6
	pfGasLimit  = 7
	pfGasPrice  = 8
	pfData      = 9
	pfSignature = 10
	pfPublicKey = 11
	pfChainID   = 13
)

func appendVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func appendTag(buf []byte, field int, wire byte) []byte {
	return appendVarint(buf, uint64(field)<<3|uint64(wire))
}

func appendUintField(buf []byte, field int, v uint64, always bool) []byte {
	if v == 0 && !always {
		return buf
	}
	buf = appendTag(buf, field, 0)
	return appendVarint(buf, v)
}

func appendBytesField(buf []byte, field int, data []byte, always bool) []byte {
	if len(data) == 0 && !always {
		return buf
	}
	buf = appendTag(buf, field, 2)
	buf = appendVarint(buf, uint64(len(data)))
	return append(buf, data...)
}

func appendBigField(buf []byte, field int, v *big.Int) []byte {
	if v == nil || v.Sign() == 0 {
		return buf
	}
	return appendBytesField(buf, field, v.Bytes(), false)
}

// ProtoEncode returns the node-compatible protobuf wire encoding of tx,
// including signature and public key when present.
func (tx *Transaction) ProtoEncode() []byte {
	if tx == nil {
		return nil
	}
	var buf []byte
	buf = appendUintField(buf, pfVersion, uint64(tx.Version), false)
	buf = appendUintField(buf, pfType, uint64(tx.Type), false)
	buf = appendUintField(buf, pfNonce, tx.Nonce, false)
	buf = appendBytesField(buf, pfFrom, tx.From[:], false)
	if tx.To != nil {
		buf = appendBytesField(buf, pfTo, tx.To[:], false)
	}
	buf = appendBigField(buf, pfValue, tx.Value)
	buf = appendUintField(buf, pfGasLimit, tx.Gas, false)
	buf = appendBigField(buf, pfGasPrice, tx.GasPrice)
	buf = appendBytesField(buf, pfData, tx.Data, false)
	buf = appendBytesField(buf, pfSignature, tx.Signature, true)
	buf = appendBytesField(buf, pfPublicKey, tx.PublicKey, true)
	buf = appendUintField(buf, pfChainID, tx.ChainID, true)
	return buf
}

// protoEncodeForSigning encodes tx with empty Signature/PublicKey (matching
// node SigningHash's txCopy fields).
func (tx *Transaction) protoEncodeForSigning() []byte {
	cp := *tx
	cp.Signature = nil
	cp.PublicKey = nil
	return cp.ProtoEncode()
}

// PrepareForSigning fills the sender fields required by the node's protobuf
// signature verification and clears any previous signature.
func (tx *Transaction) PrepareForSigning(from common.Address, publicKey []byte, chainID uint64) {
	if tx == nil {
		return
	}
	tx.From = from
	tx.PublicKey = append([]byte(nil), publicKey...)
	tx.ChainID = chainID
	tx.Signature = nil
	tx.hash = nil
}

// SigningDigest returns the 32-byte digest the node verifies:
// SHA3-256("Quantaureum Transaction v1\x00" || proto-without-signature).
func (tx *Transaction) SigningDigest() []byte {
	pre := append([]byte(nil), signingDomainSeparator...)
	pre = append(pre, tx.protoEncodeForSigning()...)
	sum := sha3.Sum256(pre)
	return sum[:]
}
