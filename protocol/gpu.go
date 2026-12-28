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

// ValidateGPURequestJSON checks a standalone request against the single
// exclusive GPU profile. Supply dedicatedBytes from independent evidence,
// using zero for unknown capacity. Shared system memory is excluded.
// Success establishes no device selection, reservation or authorization.
func ValidateGPURequestJSON(raw []byte, dedicatedBytes int64) error {
	if len(raw) > 64<<10 || dedicatedBytes < 0 {
		return ErrInvalidGPURequest
	}

	// Use exact decoded keys to avoid struct case folding. Preserve presence
	// until the optional minimum and required boolean have been checked.
	var fields map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(raw), &fields); err != nil {
		return ErrInvalidGPURequest
	}
	for key := range fields {
		switch key {
		case "count", "exclusive", "min_dedicated_bytes":
		default:
			return ErrInvalidGPURequest
		}
	}

	var count, minimum int64
	var exclusive *bool
	if err := json.Unmarshal(fields["count"], &count); err != nil || count <= 0 {
		return ErrInvalidGPURequest
	}
	if err := json.Unmarshal(fields["exclusive"], &exclusive); err != nil || exclusive == nil {
		return ErrInvalidGPURequest
	}
	if value, present := fields["min_dedicated_bytes"]; present {
		if err := json.Unmarshal(value, &minimum); err != nil || minimum <= 0 {
			return ErrInvalidGPURequest
		}
	}
	if count != 1 || !*exclusive || minimum > dedicatedBytes {
		return ErrUnsupportedGPURequest
	}
	return nil
}
