package protocol_test

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestValidateGPURequestJSON(t *testing.T) {
	const valid = `{"count":1,"exclusive":true}`
	const minimum = `{"exclusive":true,"min_dedicated_bytes":4096,"count":1}`
	atLimit := valid + strings.Repeat(" ", (64<<10)-len(valid))
	invalid, unsupported := protocol.ErrInvalidGPURequest, protocol.ErrUnsupportedGPURequest
	for _, tc := range []struct {
		name      string
		raw       string
		dedicated int64
		want      error
	}{
		{"single", valid, 0, nil},
		{"minimum_exact", minimum, 4096, nil},
		{"minimum_exceeded", minimum, 4097, nil},
		{"below_minimum", minimum, 4095, unsupported},
		{"unknown_capacity", minimum, 0, unsupported},
		{"invalid_capacity", valid, -1, invalid},
		{"unit_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":1}`, 1, nil},
		{"max_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":9223372036854775807}`, math.MaxInt64, nil},
		{"no_float_rounding", `{"count":1,"exclusive":true,"min_dedicated_bytes":9007199254740993}`, 9007199254740992, unsupported},
		{"multiple", `{"count":2,"exclusive":true}`, 0, unsupported},
		{"shared", `{"count":1,"exclusive":false}`, 0, unsupported},
		{"invalid_before_unsupported", `{"count":2,"exclusive":false,"min_dedicated_bytes":0}`, 0, invalid},
		{"empty", "", 0, invalid},
		{"null", "null", 0, invalid},
		{"array", "[]", 0, invalid},
		{"empty_object", "{}", 0, invalid},
		{"missing_count", `{"exclusive":true}`, 0, invalid},
		{"missing_exclusive", `{"count":1}`, 0, invalid},
		{"null_count", `{"count":null,"exclusive":true}`, 0, invalid},
		{"null_exclusive", `{"count":1,"exclusive":null}`, 0, invalid},
		{"null_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":null}`, 1, invalid},
		{"zero_count", `{"count":0,"exclusive":true}`, 0, invalid},
		{"negative_count", `{"count":-1,"exclusive":true}`, 0, invalid},
		{"zero_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":0}`, 1, invalid},
		{"negative_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":-1}`, 1, invalid},
		{"string_count", `{"count":"1","exclusive":true}`, 0, invalid},
		{"fractional_count", `{"count":1.5,"exclusive":true}`, 0, invalid},
		{"overflow_count", `{"count":9223372036854775808,"exclusive":true}`, 0, invalid},
		{"number_exclusive", `{"count":1,"exclusive":1}`, 0, invalid},
		{"string_exclusive", `{"count":1,"exclusive":"true"}`, 0, invalid},
		{"string_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":"1"}`, 1, invalid},
		{"overflow_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":9223372036854775808}`, math.MaxInt64, invalid},
		{"duplicate_count", `{"count":1,"count":1,"exclusive":true}`, 0, invalid},
		{"escaped_duplicate", `{"count":1,"exclusive":false,"\u0065xclusive":true}`, 0, invalid},
		{"duplicate_minimum", `{"count":1,"exclusive":true,"min_dedicated_bytes":2,"min_dedicated_bytes":1}`, 1, invalid},
		{"count_alias", `{"Count":1,"exclusive":true}`, 0, invalid},
		{"exclusive_alias", `{"count":1,"EXCLUSIVE":true}`, 0, invalid},
		{"minimum_alias", `{"count":1,"exclusive":true,"minDedicatedBytes":1}`, 1, invalid},
		{"malformed", valid[:len(valid)-1], 0, invalid},
		{"trailing", valid + " null", 0, invalid},
		{"invalid_utf8", `{"cou` + "\xff" + `nt":1,"exclusive":true}`, 0, invalid},
		{"size_exact", atLimit, 0, nil},
		{"size_over", atLimit + " ", 0, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			got := protocol.ValidateGPURequestJSON(raw, tc.dedicated)
			if got != tc.want || !bytes.Equal(raw, []byte(tc.raw)) {
				t.Fatal("unexpected GPU request classification or input mutation")
			}
		})
	}
}

func TestGPURequestDecodeStrictRejectsInvalidUTF8(t *testing.T) {
	// Isolate UTF-8 handling from the request's key and type checks.
	raw := []byte(`{"value":"` + "\xff" + `"}`)
	var permissive, strict map[string]string
	if err := json.Unmarshal(raw, &permissive); err != nil || permissive["value"] != "\ufffd" {
		t.Fatal("permissive decoder did not replace the invalid byte")
	}
	if err := protocol.DecodeStrict(bytes.NewReader(raw), &strict); err == nil {
		t.Fatal("strict decoder accepted invalid UTF-8 inside a string")
	}
}

func TestGPURequestRejectsSelectors(t *testing.T) {
	for _, key := range []string{"runtime", "backend", "device_id", "assignment_ref", "cdi", "labels", "env", "provider_options", "other"} {
		t.Run(key, func(t *testing.T) {
			raw := []byte(`{"count":1,"exclusive":true,"` + key + `":"synthetic-marker"}`)
			if protocol.ValidateGPURequestJSON(raw, 1) != protocol.ErrInvalidGPURequest {
				t.Fatal("unexpected selector acceptance or payload-bearing diagnostic")
			}
		})
	}
}
