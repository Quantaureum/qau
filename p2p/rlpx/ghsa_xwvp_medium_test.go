package rlpx

import (
	"testing"

	"github.com/quantaureum/qau/crypto"
)

func TestGHSAXwvpResponderSignatureBindsInitiatorTranscript(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	defer func() { _ = kp.Private.Zeroize() }()

	initMsg := makeValidAuthMessage()
	// Sign the initiator message with a real key so the transcript is a
	// syntactically complete auth message.
	signData := buildAuthSignData(initMsg)
	sig, err := crypto.Sign(kp.Private, signData)
	if err != nil {
		t.Fatalf("sign init: %v", err)
	}
	initMsg.Signature = sig

	resp := makeValidAuthResponse()
	respSig, err := crypto.Sign(kp.Private, buildAuthResponseSignData(resp, initMsg))
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	resp.Signature = respSig
	if err := verifyAuthResponseSignature(resp, kp.Public, initMsg); err != nil {
		t.Fatalf("verify with transcript: %v", err)
	}
	other := makeValidAuthMessage()
	if err := verifyAuthResponseSignature(resp, kp.Public, other); err == nil {
		t.Fatal("responder signature verified against a different initiator transcript")
	}
}
