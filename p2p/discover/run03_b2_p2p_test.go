// Quantaureum Node source, version 1.0.0.
package discover

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/crypto/sha3"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/p2p/enode"
)

// buildTestENRNode constructs a fully valid, signed, PoW-bearing ENR node at
// the given IP/port. It is used to exercise the ENR admission path end to end.
func buildTestENRNode(t *testing.T, ip net.IP, port int) *enode.Node {
	t.Helper()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pubBytes := kp.Public.Bytes()

	r := enode.NewRecord()
	r.SetSeq(1)
	r.SetID("qnr-v1")
	r.SetPublicKey(pubBytes)
	r.SetIP(ip)
	r.SetTCP(port)
	r.SetUDP(port)

	id := enode.DeriveID(pubBytes)
	r.SetPoWNonce(findTestPoWNonce(id))

	sig, err := crypto.Sign(kp.Private, r.EncodeSignedData())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	r.SetSignature(sig)

	node, err := r.ToNode()
	if err != nil {
		t.Fatalf("ToNode: %v", err)
	}
	if !node.HasENR() {
		t.Fatal("constructed node unexpectedly lacks ENR")
	}
	if node.ID() != id {
		t.Fatalf("node ID mismatch: got %s want %s", node.ID().Hex(), id.Hex())
	}
	return node
}

// findTestPoWNonce searches for a nonce satisfying VerifyProofOfWork for id.
func findTestPoWNonce(id enode.ID) uint64 {
	target := new(big.Int).Lsh(big.NewInt(1), uint(256-MinProofOfWorkDifficulty))
	var data [40]byte
	copy(data[:32], id[:])
	for i := uint64(0); i < 1<<32; i++ {
		binary.LittleEndian.PutUint64(data[32:], i)
		h := sha3.New256()
		h.Write(data[:])
		hash := h.Sum(nil)
		if new(big.Int).SetBytes(hash).Cmp(target) < 0 {
			return i
		}
	}
	return 0
}

// validIPv4 returns a globally routable (non-bogon, non-TEST-NET) IPv4
// address in the 193.0.0.0/8 range. ValidateNodeID rejects documentation and
// loopback ranges, so e2e admission paths must use a routable address.
func validIPv4(i int) net.IP {
	return net.IPv4(193, 0, byte(i>>8)/2+1, byte(i&0xff)+1)
}

// TestRun03P2P_EndpointVerifiedRejectsENRLessNode verifies that a PONG-proven
// (IP,port) cannot promote an ENR-less node whose ID came from an
// unauthenticated PING payload into a routing bucket. The endpoint proof only
// authenticates the address, never the node ID, so an ENR-less node must stay
// in the bounded quarantine pool until it presents a signed ENR.
func TestRun03P2P_EndpointVerifiedRejectsENRLessNode(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	attackerID := enode.ID{0xAB, 0xCD, 0xEF}
	node := enode.NewNode(attackerID, net.IPv4(203, 0, 113, 50), 30303, 30303)

	if err := table.AddEndpointVerifiedNode(node); err != nil {
		t.Fatalf("AddEndpointVerifiedNode returned error: %v", err)
	}
	if table.Len() != 0 {
		t.Fatalf("ENR-less node promoted into routing bucket on endpoint proof alone: Len=%d", table.Len())
	}
	if got := table.FindClosest(attackerID, 10); len(got) != 0 {
		t.Fatalf("ENR-less endpoint-verified node returned by FindClosest: %d nodes", len(got))
	}
	if _, err := table.GetNode(attackerID); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("ENR-less endpoint-verified node present in table: err=%v", err)
	}

	// The candidate may only sit in the bounded quarantine pool.
	table.mu.RLock()
	_, quarantined := table.unverified[attackerID]
	table.mu.RUnlock()
	if !quarantined {
		t.Fatal("ENR-less endpoint-verified node neither quarantined nor admitted")
	}
}

// TestRun03P2P_HandlePingENRLessNotAdmittedAfterPong drives the actual
// PING -> verification PING -> PONG path and confirms the attacker-chosen
// ENR-less node ID is never written into a routing bucket, while the sender
// is still marked endpoint-verified (endpoint proof still works for FINDNODE).
//
// The transport's packet dispatcher is driven synchronously. The PONG is
// built from the pending verification request the transport registered for
// the attacker endpoint, so handlePong's request and address checks match.
func TestRun03P2P_HandlePingENRLessNotAdmittedAfterPong(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	self := enode.NewNode(enode.ID{0x01}, net.ParseIP("127.0.0.1"), 40000, 40000)
	transport, err := NewUDPTransport(ctx, self, table, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewUDPTransport: %v", err)
	}
	defer transport.Close()

	attackerAddr := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 41001}
	attackerID := enode.ID{0xDE, 0xAD, 0xBE, 0xEF}
	payload := make([]byte, 4+32)
	binary.BigEndian.PutUint32(payload[:4], 0x11223344)
	copy(payload[4:], attackerID[:])
	transport.handlePacket(&udpPacket{data: append([]byte{1}, payload...), from: attackerAddr})

	// Wait for the verification PING to be registered as pending.
	var reqID uint32
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && reqID == 0 {
		transport.pendingMu.Lock()
		for id, req := range transport.pending {
			if req.expectedAddr != nil && sameUDPAddr(req.expectedAddr, attackerAddr) {
				reqID = id
			}
		}
		transport.pendingMu.Unlock()
		if reqID == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if reqID == 0 {
		t.Fatal("verification PING was not registered for the attacker endpoint (test setup failure)")
	}

	// PONG the attacker would send: type(2) || reqID || local node ID.
	pong := make([]byte, 1+4+32)
	pong[0] = 2
	binary.BigEndian.PutUint32(pong[1:5], reqID)
	copy(pong[5:37], self.ID().Bytes())
	transport.handlePacket(&udpPacket{data: pong, from: attackerAddr})

	if !transport.isVerified(attackerAddr.IP.String()) {
		t.Fatal("endpoint proof did not complete after PONG (test setup failure)")
	}
	if table.Len() != 0 {
		t.Fatalf("ENR-less node admitted to bucket after PING/PONG: Len=%d", table.Len())
	}
	if got := table.FindClosest(attackerID, 10); len(got) != 0 {
		t.Fatalf("ENR-less node exposed via FindClosest after PING/PONG: %d", len(got))
	}
	if _, err := table.GetNode(attackerID); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("ENR-less node resolvable after PING/PONG: err=%v", err)
	}
}

// TestRun03P2P_BootstrapENRLessNotPromotedWithSkipIDValidation verifies the
// bootstrap path: an ENR-less candidate pinged by Bootstrap() is not promoted
// to a bucket by the PONG, even when ID validation is bypassed (scale tests).
func TestRun03P2P_BootstrapENRLessNotPromotedWithSkipIDValidation(t *testing.T) {
	table, err := NewTable(&Config{SkipIDValidation: true})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	node := enode.NewNode(enode.ID{0x77, 0x01}, net.IPv4(203, 0, 113, 77), 30303, 30303)
	if err := table.AddEndpointVerifiedNode(node); err != nil {
		t.Fatalf("AddEndpointVerifiedNode: %v", err)
	}
	if table.Len() != 0 {
		t.Fatalf("ENR-less node promoted despite SkipIDValidation: Len=%d", table.Len())
	}
}

// TestRun03P2P_EndpointVerifiedENRLessDoesNotDrainIPQuota verifies repeated
// PONG-proven ENR-less candidates on one IP cannot burn the per-IP admission
// quota and lock out a genuine ENR-bearing node on that same IP.
func TestRun03P2P_EndpointVerifiedENRLessDoesNotDrainIPQuota(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	ip := validIPv4(88)
	for i := 0; i < 10; i++ {
		id := enode.ID{0x10, byte(i)}
		_ = table.AddEndpointVerifiedNode(enode.NewNode(id, ip, 30000+i, 30000+i))
	}
	// Genuine ENR-bearing node on the same IP must not be locked out by the
	// candidate churn.
	real := buildTestENRNode(t, ip, 30303)
	if err := table.AddEndpointVerifiedNode(real); err != nil {
		t.Fatalf("ENR-bearing node rejected after ENR-less endpoint-verified churn: %v", err)
	}
	if table.Len() != 1 {
		t.Fatalf("expected exactly the ENR-bearing node in table, Len=%d", table.Len())
	}
}

// TestRun03P2P_ENRAdmissionRequiresEndpointProof verifies that an
// unsolicited ENR pushed through AddNode is quarantined until the claimed
// endpoint answers our PING with a matching PONG: a peer cannot squat honest
// nodes' IP/subnet admission quota by claiming their addresses.
func TestRun03P2P_ENRAdmissionRequiresEndpointProof(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	victimIP := validIPv4(91) // globally routable (ValidateNodeID rejects TEST-NET)
	squatter := buildTestENRNode(t, victimIP, 30400)
	if err := table.AddNode(squatter); err != nil {
		t.Fatalf("AddNode(squatter ENR): %v", err)
	}

	// (a) Unsolicited ENR must NOT occupy a routing bucket.
	if table.Len() != 0 {
		t.Fatalf("ENR pushed without endpoint proof entered a routing bucket: Len=%d", table.Len())
	}
	if got := table.FindClosest(squatter.ID(), 10); len(got) != 0 {
		t.Fatalf("unsolicited ENR exposed via FindClosest: %d", len(got))
	}
	if _, err := table.GetNode(squatter.ID()); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("unsolicited ENR resolvable via GetNode: err=%v", err)
	}

	// (b) The squatter's claimed IP must NOT have been charged against the
	// per-IP quota: genuine nodes at the victim IP must still be admitted up
	// to MaxConnectionsPerIP.
	for i := 0; i < MaxConnectionsPerIP; i++ {
		genuine := buildTestENRNode(t, victimIP, 30500+i)
		if err := table.AddEndpointVerifiedNode(genuine); err != nil {
			t.Fatalf("genuine endpoint-proven node %d at victim IP rejected (IP quota squatted by unsolicited ENR): %v", i, err)
		}
	}
	if table.Len() != MaxConnectionsPerIP {
		t.Fatalf("expected %d genuine nodes admitted, Len=%d", MaxConnectionsPerIP, table.Len())
	}

	// (c) The quarantine pool is bounded: flooding distinct ENR nodes is capped.
	floodIP := validIPv4(0x4401)
	for i := 0; i < maxUnverifiedCandidates+5; i++ {
		id := enode.ID{0x20, byte(i >> 8), byte(i)}
		_ = table.AddNode(enode.NewNode(id, floodIP, 31000+i, 31000+i))
	}
	table.mu.RLock()
	poolLen := len(table.unverified)
	table.mu.RUnlock()
	if poolLen > maxUnverifiedCandidates {
		t.Fatalf("quarantine pool grew beyond cap: %d > %d", poolLen, maxUnverifiedCandidates)
	}

	// (d) Endpoint proof promotes the ENR node into the table.
	table2, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable2: %v", err)
	}
	defer table2.Close()
	if err := table2.AddNode(squatter); err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	if err := table2.AddEndpointVerifiedNode(squatter); err != nil {
		t.Fatalf("AddEndpointVerifiedNode: %v", err)
	}
	if table2.Len() != 1 {
		t.Fatalf("endpoint-proven ENR node not admitted: Len=%d", table2.Len())
	}
}

// TestRun03P2P_VerificationPingPerIPBudget verifies verification-PING
// goroutines are accounted per source IP (a per-IP in-flight budget), so a
// single IP cannot hold more than its share of the global semaphore slots and
// starve honest peers' endpoint verification.
func TestRun03P2P_VerificationPingPerIPBudget(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	self := enode.NewNode(enode.ID{0x02}, net.ParseIP("127.0.0.1"), 40001, 40001)
	transport, err := NewUDPTransport(ctx, self, table, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewUDPTransport: %v", err)
	}
	defer transport.Close()

	// The per-IP PING rate limiter admits 10 PINGs per 10s window, so one IP
	// can push 10 verification PINGs that each block for the full 5s response
	// timeout. The per-IP budget must keep that IP well below its 10-PING
	// allowance (and below the global semaphore), otherwise a handful of
	// cheap PING sources can fill all 100 global slots and starve honest
	// peers' endpoint verification.
	const perIPPingAllowance = 10
	from := &net.UDPAddr{IP: net.IP{203, 0, 113, 200}, Port: 40404}
	payload := make([]byte, 4+32)
	launched := 0
	for i := 0; i < perIPPingAllowance; i++ {
		binary.BigEndian.PutUint32(payload[:4], uint32(i+1))
		payload[4] = byte(i + 1)
		before := 0
		transport.rateLimiterMu.Lock()
		if transport.verificationInFlight != nil {
			before = transport.verificationInFlight[from.IP.String()]
		}
		transport.rateLimiterMu.Unlock()
		transport.handlePing(from, payload)
		after := before
		transport.rateLimiterMu.Lock()
		if transport.verificationInFlight != nil {
			after = transport.verificationInFlight[from.IP.String()]
		}
		transport.rateLimiterMu.Unlock()
		if after > before {
			launched += after - before
		}
	}

	if transport.verificationInFlight == nil {
		t.Fatal("transport does not track per-IP in-flight verification PINGs (no per-IP fairness budget)")
	}
	if launched == 0 {
		t.Fatal("no verification PING goroutine accounted for the first PINGs (over-blocking)")
	}
	if launched > maxConcurrentVerificationPINGs/5 {
		t.Fatalf("single IP holds %d of %d concurrent verification PINGs from its 10-PING allowance (no effective per-IP budget: one IP can starve the global semaphore)", launched, maxConcurrentVerificationPINGs)
	}
}
