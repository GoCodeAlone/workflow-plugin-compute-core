package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const (
	// A worker advertises this capability only when its lease, proof, and
	// artifact paths all support the attempt binding. A capability snapshot
	// by itself is not evidence that the server negotiated it.
	CapabilityTagLeaseAttemptBindingV1 = "lease-attempt-binding-v1"
	LeaseAttemptBindingVersionV1       = "v1"

	// LeaseAttemptBindingHeader negotiates the wire version, including
	// generation-aware read responses. LeaseAttemptIDHeader carries the
	// issued generation on an authenticated task artifact upload.
	LeaseAttemptBindingHeader = "X-Workflow-Compute-Lease-Attempt-Binding"
	LeaseAttemptIDHeader      = "X-Workflow-Compute-Lease-Attempt-ID"
)

var errLeaseAttemptID = errors.New("lease_attempt_id must be a nonzero 32-byte value encoded as lowercase hexadecimal")
var errLeaseAttemptMismatch = errors.New("lease attempt binding does not match current authority")

// ValidateLeaseAttemptID checks the exact encoding of a server-issued opaque
// generation. The identifier is not a bearer credential. Issuing unpredictable
// unique values and durably binding them to lease/tenant/worker authority are
// the host's responsibility.
func ValidateLeaseAttemptID(id string) error {
	if len(id) != 64 || id == strings.Repeat("0", 64) {
		return errLeaseAttemptID
	}
	decoded, err := hex.DecodeString(id)
	if err != nil || hex.EncodeToString(decoded) != id {
		return errLeaseAttemptID
	}
	return nil
}

// ValidateLeaseAttemptBinding is fail-closed: both values must be present,
// canonical and equal. The expected value must be loaded from current durable
// host authority, never supplied by the worker. This does not replace lease
// expiry, credential, scope, receipt-signature or provider-specific checks.
// A legacy path is an explicit host policy decision, not an empty binding.
func ValidateLeaseAttemptBinding(expected, submitted string) error {
	if ValidateLeaseAttemptID(expected) != nil || ValidateLeaseAttemptID(submitted) != nil || expected != submitted {
		return errLeaseAttemptMismatch
	}
	return nil
}

// ValidateLeaseAttemptJSON reports whether a top-level wire object explicitly
// supplies lease_attempt_id and validates its unambiguous spelling, presence
// and string type. It must be called on bounded raw JSON before strict typed
// proof ingress decoding (which alone cannot distinguish absent, null or
// duplicate fields). A nested application payload is deliberately not searched.
// Unknown unrelated fields and full receipt validation remain the caller's
// responsibility. An explicit invalid field is an error, never legacy mode.
func ValidateLeaseAttemptJSON(raw []byte) (present bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return false, errors.New("lease attempt wire object is invalid")
	}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return present, errors.New("lease attempt wire object is invalid")
		}
		isAttempt := strings.EqualFold(name, "lease_attempt_id")
		if isAttempt {
			if present || name != "lease_attempt_id" {
				return true, errors.New("lease_attempt_id is ambiguous")
			}
			present = true
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return present, errors.New("lease attempt wire object is invalid")
		}
		if isAttempt {
			var id string
			if json.Unmarshal(value, &id) != nil || ValidateLeaseAttemptID(id) != nil {
				return true, errLeaseAttemptID
			}
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return present, errors.New("lease attempt wire object is invalid")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return present, errors.New("lease attempt wire object is invalid")
	}
	return present, nil
}
