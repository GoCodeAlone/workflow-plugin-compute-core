package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountRewardPolicyExtensionWire(t *testing.T) {
	const wire = `{"rewards":[{"org_id":"org-1","account_id":"worker-1","units":{"cpu_millis":1000},"policy":"points","points":1,"badge":"night-builder","policy_counter":9007199254740993,"policy_detail":{"enabled":true}}],"summary":{"total":1}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/rewards" {
			t.Error("unexpected reward request")
		}
		_, _ = w.Write([]byte(wire))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	list, err := client.ListRewards(context.Background())
	if err != nil || len(list.Rewards) != 1 {
		t.Fatalf("reward read failed: %v", err)
	}
	r := list.Rewards[0]
	extensions, err := r.RewardExtensions()
	if err != nil {
		t.Fatal(err)
	}
	if r.AccountID != "worker-1" || r.OrgID != "org-1" || r.Points != 1 ||
		string(extensions["badge"]) != `"night-builder"` || string(extensions["policy_counter"]) != "9007199254740993" {
		t.Fatal("typed reward or policy extensions changed")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var actual map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(encoded), &actual); err != nil ||
		string(actual["badge"]) != `"night-builder"` ||
		string(actual["policy_counter"]) != "9007199254740993" ||
		string(actual["policy_detail"]) != `{"enabled":true}` ||
		string(actual["account_id"]) != `"worker-1"` {
		t.Fatal("policy extension did not round-trip as top-level JSON")
	}
	if _, ok := actual["extensions"]; ok {
		t.Fatal("introduced a new wire envelope")
	}
}

func TestAccountRewardExtensionRejectsInvalidWire(t *testing.T) {
	for _, tc := range []struct{ name, wire string }{
		{"null", "null"},
		{"scalar", "1"},
		{"array", "[]"},
		{"duplicate", `{"badge":"a","badge":"b"}`},
		{"duplicate-known", `{"account_id":"a","account_id":"b"}`},
		{"alias", `{"ACCOUNT_ID":"a"}`},
		{"alias-plus-exact", `{"account_id":"a","AccountID":"a"}`},
		{"reserved-container", `{"extensions":{}}`},
		{"nested-duplicate", `{"badge":{"a":1,"a":2}}`},
		{"typed-nested-unknown", `{"units":{"not_a_unit":1}}`},
		{"typed-invalid", `{"points":"not-a-number"}`},
		{"trailing", `{} {}`},
		{"invalid-utf8", "{\"badge\":\"\xff\"}"},
		{"oversized-key", "{\"" + strings.Repeat("x", maxRewardExtensionKeyBytes+1) + "\":1}"},
		{"oversized-value", "{\"badge\":\"" + strings.Repeat("x", maxRewardExtensionBytes) + "\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r AccountReward
			if err := DecodeStrict(strings.NewReader(tc.wire), &r); err == nil {
				t.Fatal("accepted invalid reward")
			}
		})
	}
	fields := make(map[string]json.RawMessage)
	for i := 0; i <= maxRewardExtensionFields; i++ {
		fields[strings.Repeat("x", i+1)] = json.RawMessage("1")
	}
	tooMany, err := json.Marshal(fields)
	var reward AccountReward
	if err != nil || DecodeStrict(bytes.NewReader(tooMany), &reward) == nil {
		t.Fatal("accepted too many fields")
	}
	var nonReward ContributionUnits
	if err := DecodeStrict(strings.NewReader(`{"badge":"night-builder"}`), &nonReward); err == nil {
		t.Fatal("non-reward decoder became permissive")
	}
}

func TestAccountRewardExtensionRejectsMarshalCollisions(t *testing.T) {
	for _, key := range []string{"account_id", "ACCOUNT_ID", "AccountID", "extensions"} {
		r := AccountReward{AccountID: "worker-1"}
		if _, err := r.WithRewardExtensions(map[string]json.RawMessage{key: json.RawMessage(`"foreign"`)}); err == nil {
			t.Fatalf("accepted reserved extension %s", key)
		}
	}
	var r AccountReward
	if _, err := r.WithRewardExtensions(map[string]json.RawMessage{"badge": json.RawMessage(`{"a":1,"a":2}`)}); err == nil {
		t.Fatal("accepted nested duplicate")
	}
}

// This compile-time assertion preserves both equality and map-key usage.
var _ = map[AccountReward]struct{}{}

func TestAccountRewardComparableExtensionCustody(t *testing.T) {
	var left, right AccountReward
	for _, tc := range []struct {
		dest *AccountReward
		wire string
	}{
		{&left, `{"account_id":"worker-1","org_id":"org-1","badge":"night-builder","detail":{"b":9007199254740993,"a":"\u006f\u006b"}}`},
		{&right, `{ "detail": { "a": "ok", "b": 9007199254740993 }, "badge":"night-builder", "org_id":"org-1","account_id":"worker-1"}`},
	} {
		if err := DecodeStrict(strings.NewReader(tc.wire), tc.dest); err != nil {
			t.Fatal(err)
		}
	}
	if left != right || len(map[AccountReward]struct{}{left: {}, right: {}}) != 1 {
		t.Fatal("equivalent independently constructed rewards differ")
	}
	encoded, err := json.Marshal(left)
	var roundtrip AccountReward
	if err != nil || DecodeStrict(bytes.NewReader(encoded), &roundtrip) != nil || roundtrip != left {
		t.Fatal("canonical reward roundtrip changed equality")
	}
	fields, err := left.RewardExtensions()
	if err != nil {
		t.Fatal(err)
	}
	fields["badge"][1] = 'x'
	if left != right {
		t.Fatal("accessor changed immutable reward")
	}
	var zero AccountReward
	empty, err := zero.WithRewardExtensions(map[string]json.RawMessage{})
	if err != nil || empty != zero {
		t.Fatal("empty extension changed zero semantics")
	}
	input := map[string]json.RawMessage{"badge": json.RawMessage(`"night-builder"`)}
	with, err := zero.WithRewardExtensions(input)
	if err != nil {
		t.Fatal(err)
	}
	input["badge"][1] = 'x'
	snapshot, err := with.RewardExtensions()
	if err != nil || string(snapshot["badge"]) != `"night-builder"` {
		t.Fatal("constructor retained caller bytes")
	}
	cleared, err := with.WithRewardExtensions(nil)
	if err != nil || cleared != zero {
		t.Fatal("clearing extensions did not restore zero")
	}
}

func TestAccountRewardExtensionExactBounds(t *testing.T) {
	var zero AccountReward
	for _, tc := range []struct {
		name   string
		fields map[string]json.RawMessage
		ok     bool
	}{
		{"max-key", map[string]json.RawMessage{strings.Repeat("k", maxRewardExtensionKeyBytes): json.RawMessage("1")}, true},
		{"key-over", map[string]json.RawMessage{strings.Repeat("k", maxRewardExtensionKeyBytes+1): json.RawMessage("1")}, false},
		{"max-total", map[string]json.RawMessage{"a": json.RawMessage("\"" + strings.Repeat("x", maxRewardExtensionBytes-4) + "\""), "b": json.RawMessage("1")}, false},
		{"exact-total", map[string]json.RawMessage{"a": json.RawMessage("\"" + strings.Repeat("x", maxRewardExtensionBytes-5) + "\""), "b": json.RawMessage("1")}, true},
		{"exact-total-escaped-output", map[string]json.RawMessage{"a": json.RawMessage("\"" + strings.Repeat("<", maxRewardExtensionBytes-3) + "\"")}, true},
		{"max-depth", map[string]json.RawMessage{"depth": json.RawMessage(strings.Repeat("[", maxRewardExtensionDepth) + "0" + strings.Repeat("]", maxRewardExtensionDepth))}, true},
		{"depth-over", map[string]json.RawMessage{"depth": json.RawMessage(strings.Repeat("[", maxRewardExtensionDepth+1) + "0" + strings.Repeat("]", maxRewardExtensionDepth+1))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := zero.WithRewardExtensions(tc.fields)
			if (err == nil) != tc.ok {
				t.Fatalf("bound acceptance = %t, want %t", err == nil, tc.ok)
			}
			if tc.ok {
				encoded, err := json.Marshal(got)
				var decoded AccountReward
				if err != nil || DecodeStrict(bytes.NewReader(encoded), &decoded) != nil || decoded != got {
					t.Fatal("accepted boundary did not roundtrip")
				}
			}
		})
	}
}
