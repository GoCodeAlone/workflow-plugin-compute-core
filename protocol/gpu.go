package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
)

var (
	// ErrInvalidGPURequest indicates malformed input or a negative capacity.
	ErrInvalidGPURequest = errors.New("invalid GPU request")
	// ErrUnsupportedGPURequest indicates a valid requirement outside the
	// single exclusive device profile or its known dedicated capacity.
	ErrUnsupportedGPURequest = errors.New("unsupported GPU request")
)

// GPURequest is the canonical provider-neutral GPU placement requirement.
// The zero value denotes omission in a containing placement requirement; an
// explicitly supplied JSON object must satisfy the single exclusive profile.
type GPURequest struct {
	Count             int64 `json:"count"`
	Exclusive         bool  `json:"exclusive"`
	MinDedicatedBytes int64 `json:"min_dedicated_bytes,omitempty"`
}

func (r GPURequest) Validate() error {
	if r.Count <= 0 || r.MinDedicatedBytes < 0 {
		return ErrInvalidGPURequest
	}
	if r.Count != 1 || !r.Exclusive {
		return ErrUnsupportedGPURequest
	}
	return nil
}

// ValidateCapacity uses independently supplied dedicated device capacity.
// Zero is unknown; shared system memory is not device capacity.
func (r GPURequest) ValidateCapacity(dedicatedBytes int64) error {
	if dedicatedBytes < 0 {
		return ErrInvalidGPURequest
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if r.MinDedicatedBytes > dedicatedBytes {
		return ErrUnsupportedGPURequest
	}
	return nil
}

func (r *GPURequest) UnmarshalJSON(raw []byte) error {
	parsed, err := parseGPURequestJSON(raw)
	if err != nil {
		return err
	}
	if err := parsed.Validate(); err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ValidateGPURequestJSON checks a standalone request against the single
// exclusive GPU profile. Supply dedicatedBytes from independent evidence,
// using zero for unknown capacity. Shared system memory is excluded.
// Success establishes no device selection, reservation or authorization.
func ValidateGPURequestJSON(raw []byte, dedicatedBytes int64) error {
	if dedicatedBytes < 0 {
		return ErrInvalidGPURequest
	}
	parsed, err := parseGPURequestJSON(raw)
	if err != nil {
		return err
	}
	return parsed.ValidateCapacity(dedicatedBytes)
}

func parseGPURequestJSON(raw []byte) (GPURequest, error) {
	if len(raw) > 64<<10 {
		return GPURequest{}, ErrInvalidGPURequest
	}

	// Use exact decoded keys to avoid struct case folding. Preserve presence
	// until the optional minimum and required boolean have been checked.
	var fields map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(raw), &fields); err != nil {
		return GPURequest{}, ErrInvalidGPURequest
	}
	for key := range fields {
		switch key {
		case "count", "exclusive", "min_dedicated_bytes":
		default:
			return GPURequest{}, ErrInvalidGPURequest
		}
	}

	var count, minimum int64
	var exclusive *bool
	if err := json.Unmarshal(fields["count"], &count); err != nil || count <= 0 {
		return GPURequest{}, ErrInvalidGPURequest
	}
	if err := json.Unmarshal(fields["exclusive"], &exclusive); err != nil || exclusive == nil {
		return GPURequest{}, ErrInvalidGPURequest
	}
	if value, present := fields["min_dedicated_bytes"]; present {
		if err := json.Unmarshal(value, &minimum); err != nil || minimum <= 0 {
			return GPURequest{}, ErrInvalidGPURequest
		}
	}
	return GPURequest{Count: count, Exclusive: *exclusive, MinDedicatedBytes: minimum}, nil
}

// The first ordinary GPU profile requires an explicit generic executor and
// sandboxed-container tier. A capability tag is not an execution boundary.
func validateGPUPlacement(req PlacementRequirements) error {
	if req.GPU == (GPURequest{}) {
		return nil
	}
	if err := req.GPU.Validate(); err != nil {
		return err
	}
	if !validGPUAssignmentID(req.ExecutorProvider) || req.ExecutionSecurityTier != ExecutionSandboxedContainer {
		return ErrUnsupportedGPURequest
	}
	return nil
}

// Service and other work kinds require their own qualified lease path.
func validateCPUOrGPUPlacement(kind WorkloadKind, req PlacementRequirements) error {
	if err := validateSharedGPUPlacement(req); err != nil {
		return err
	}
	if req.SharedGPU != (SharedGPURequest{}) && kind != WorkloadProvider {
		return ErrUnsupportedGPURequest
	}
	if err := validateGPUPlacement(req); err != nil {
		return err
	}
	if req.GPU != (GPURequest{}) && kind != WorkloadCommand {
		return ErrUnsupportedGPURequest
	}
	return nil
}
