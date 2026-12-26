package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLeaseAttemptLegacyProofSignatureStable(t *testing.T) {
	r := testProofReceipt()
	if got := CredentialProofSignature(r, TokenProofKey("agent-token")); got != "credential-hmac-sha256:9eb76a64d0c2b182fb8d3b6b299e4ad4276672e7e33063e01d23957cb17b6541" {
		t.Fatalf("legacy credential signature changed: %s", got)
	}
	if got := SoftwareAgentProofSignature(r); got != "software-agent:a7bfbc3f07d810231c25c79c020cf18f137035a45ccb851c4411d1035b9f46a7" {
		t.Fatalf("legacy software signature changed: %s", got)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "lease_attempt_id") {
		t.Fatalf("legacy proof JSON changed: %s %v", raw, err)
	}
}

func TestLeaseAttemptProofBindsSignedGeneration(t *testing.T) {
	id := strings.Repeat("a", 64)
	newID := strings.Repeat("b", 64)
	r := testProofReceipt()
	r.Verifier = VerifierResult{Provider: "signed_receipt", Status: VerificationAccepted}
	r.LeaseAttemptID = id
	key := TokenProofKey("agent-token")
	r.AgentSignature = CredentialProofSignature(r, key)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if !VerifyCredentialProofSignature(r, key) || ValidateLeaseAttemptBinding(id, r.LeaseAttemptID) != nil {
		t.Fatal("current attempt refused")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ProofReceipt
	if err := DecodeStrict(strings.NewReader(string(raw)), &decoded); err != nil || decoded.LeaseAttemptID != id {
		t.Fatalf("strict round trip: %v", err)
	}
	if ValidateLeaseAttemptBinding(newID, decoded.LeaseAttemptID) == nil {
		t.Fatal("signed stale receipt accepted for successor")
	}
	decoded.LeaseAttemptID = newID
	if VerifyCredentialProofSignature(decoded, key) {
		t.Fatal("receipt remained valid after generation substitution")
	}
	decoded.LeaseAttemptID = ""
	if VerifyCredentialProofSignature(decoded, key) {
		t.Fatal("receipt remained valid after generation stripping")
	}
	for _, invalid := range []string{"", "a", strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("g", 64), id + " ", id + "a"} {
		if ValidateLeaseAttemptID(invalid) == nil || ValidateLeaseAttemptBinding(id, invalid) == nil || ValidateLeaseAttemptBinding(invalid, id) == nil {
			t.Fatalf("invalid attempt accepted: %q", invalid)
		}
		if invalid != "" {
			r.LeaseAttemptID = invalid
			r.AgentSignature = CredentialProofSignature(r, key)
			if r.Validate() == nil {
				t.Fatalf("invalid signed attempt validated: %q", invalid)
			}
		}
	}
	if ValidateLeaseAttemptBinding("", "") == nil {
		t.Fatal("missing canonical generation silently downgraded")
	}
}

func TestLeaseAttemptRawProofPresence(t *testing.T) {
	id := strings.Repeat("a", 64)
	cases := []struct {
		name, raw      string
		present, valid bool
	}{
		{"omitted", `{"id":"proof","result_preview":{"lease_attempt_id":null}}`, false, true},
		{"present", `{"lease_attempt_id":"` + id + `"}`, true, true},
		{"null", `{"lease_attempt_id":null}`, true, false},
		{"empty", `{"lease_attempt_id":""}`, true, false},
		{"number", `{"lease_attempt_id":123}`, true, false},
		{"object", `{"lease_attempt_id":{}}`, true, false},
		{"case alias", `{"LEASE_ATTEMPT_ID":"` + id + `"}`, true, false},
		{"duplicate", `{"lease_attempt_id":"` + id + `","lease_attempt_id":"` + id + `"}`, true, false},
		{"escaped duplicate", `{"lease_attempt_id":"` + id + `","lease_attempt_\u0069d":"` + id + `"}`, true, false},
		{"case duplicate", `{"lease_attempt_id":"` + id + `","LEASE_ATTEMPT_ID":"` + id + `"}`, true, false},
		{"trailing", `{"lease_attempt_id":"` + id + `"}{}`, true, false},
		{"not object", `[]`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateLeaseAttemptJSON([]byte(tc.raw))
			if got != tc.present || (err == nil) != tc.valid {
				t.Fatalf("present=%t err=%v want present=%t valid=%t", got, err, tc.present, tc.valid)
			}
		})
	}
}
