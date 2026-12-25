package precompiled

import (
	"encoding/binary"
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpMultisigV2RejectsRawSlotContractAliasing(t *testing.T) {
	caller := types.Address{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}
	victimContract := types.Address{0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab}
	to := types.Address{0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44}

	db := newFakeV2StateDB()
	// Victim contract has legacy-looking raw slots 0..2 matching the caller.
	var threshold, count, signer types.Hash
	binary.BigEndian.PutUint32(threshold[28:32], 1)
	binary.BigEndian.PutUint32(count[28:32], 1)
	copy(signer[12:32], caller[:])
	db.SetState(victimContract, stateKey(0), threshold)
	db.SetState(victimContract, stateKey(1), count)
	db.SetState(victimContract, stateKey(2), signer)
	if err := db.AddBalance(victimContract, big.NewInt(1_000_000)); err != nil {
		t.Fatalf("prefund: %v", err)
	}

	ctx := PrecompileContext{Caller: caller, Origin: caller, ChainID: 1668, BlockTime: 1_700_000_000, CallKind: CallKindCall}
	calldata := buildCreateProposalCaldata(t, victimContract, to, big.NewInt(100), 1, 1_700_001_000, nil)
	_, err := newMultisigV2Precompiled().RunWithContextV2(ctx, db, append([]byte{MultisigV2FuncCreateProposal}, calldata...))
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("raw-slot contract treated as wallet: err=%v, want not registered", err)
	}
}

func TestGHSAXwvpMultisigV2RejectsIndirectCallKinds(t *testing.T) {
	caller := types.Address{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}
	var salt [32]byte
	calldata := append([]byte{MultisigV2FuncRegisterWallet}, buildRegisterCaldata(t, 1, salt, []types.Address{caller})...)
	for _, kind := range []CallKind{CallKindStaticCall, CallKindDelegateCall, CallKindCallCode} {
		ctx := PrecompileContext{Caller: caller, Origin: caller, ChainID: 1668, BlockTime: 1_700_000_000, CallKind: kind}
		_, err := newMultisigV2Precompiled().RunWithContextV2(ctx, newFakeV2StateDB(), calldata)
		if err == nil {
			t.Fatalf("call kind %d accepted; only direct CALL is allowed", kind)
		}
	}
}

func TestGHSAXwvpMultisigV2GasCoversWritesAndVerify(t *testing.T) {
	c := newMultisigV2Precompiled()
	makeRegister := func(n int) []byte {
		out := make([]byte, 9)
		out[0] = MultisigV2FuncRegisterWallet
		binary.BigEndian.PutUint32(out[1:5], 1)
		binary.BigEndian.PutUint32(out[5:9], uint32(n))
		return out
	}
	small := c.RequiredGas(makeRegister(1))
	large := c.RequiredGas(makeRegister(types.MaxMultisigV2Signers))
	if large <= uint64(2_000_000) {
		t.Fatalf("max-signer register gas = %d, want > 2M to cover 103 writes", large)
	}
	if large-small < uint64(types.MaxMultisigV2Signers-1)*10_000 {
		t.Fatalf("register gas does not scale with signer writes: small=%d large=%d", small, large)
	}
	approveGas := c.RequiredGas([]byte{MultisigV2FuncApproveProposal, 0, 0, 0})
	if approveGas < uint64(MultisigV2GasApprove)+80_000 {
		t.Fatalf("approve gas = %d does not cover Dilithium3 verification", approveGas)
	}
}

type fakeV2CodeDB struct {
	*fakeV2StateDB
	codes map[types.Address][]byte
}

func (f *fakeV2CodeDB) GetCode(a types.Address) []byte { return f.codes[a] }

func TestGHSAXwvpMultisigV2RejectsWalletAddressWithCode(t *testing.T) {
	caller := types.Address{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}
	signer := types.Address{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	var salt [32]byte
	salt[0] = 0x55
	wallet, err := types.DeriveMultisigV2Address(1668, caller, 1, []types.Address{signer}, salt)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	db := &fakeV2CodeDB{fakeV2StateDB: newFakeV2StateDB(), codes: map[types.Address][]byte{wallet: {0x60, 0x00}}}
	ctx := PrecompileContext{Caller: caller, Origin: caller, ChainID: 1668, BlockTime: 1_700_000_000, CallKind: CallKindCall}
	calldata := append([]byte{MultisigV2FuncRegisterWallet}, buildRegisterCaldata(t, 1, salt, []types.Address{signer})...)
	if _, err := newMultisigV2Precompiled().RunWithContextV2(ctx, db, calldata); err == nil {
		t.Fatal("registration succeeded at derived address containing contract code")
	}
}
