package protocol

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Reward policies may add top-level output fields. This single DTO has an
// explicit compatibility boundary; all other control records remain strict.
// Bound extension custody separately from the Client response-body limit.
const (
	maxRewardExtensionFields   = 32
	maxRewardExtensionKeyBytes = 128
	maxRewardExtensionBytes    = 64 << 10
	maxRewardExtensionDepth    = 16
	// Escaped JSON strings can occupy six times their canonical byte size.
	// Bound lexical inputs as well as the canonical extension custody.
	maxRewardExtensionWireBytes = 6 * maxRewardExtensionBytes
)

type accountRewardWire AccountReward

var rewardReservedKeys = [...]string{"org_id", "account_id", "units", "policy", "points", "amount", "extensions"}

func rewardKeyIdentity(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", "")
}

func rewardKnownKey(key string) bool {
	for _, reserved := range rewardReservedKeys[:len(rewardReservedKeys)-1] {
		if key == reserved {
			return true
		}
	}
	return false
}

func validateRewardExtensions(fields map[string]json.RawMessage, maxBytes int) error {
	if len(fields) > maxRewardExtensionFields {
		return errors.New("too many reward extension fields")
	}
	total := 0
	for key, raw := range fields {
		if len(key) == 0 || len(key) > maxRewardExtensionKeyBytes || !utf8.ValidString(key) || strings.IndexFunc(key, unicode.IsControl) >= 0 {
			return errors.New("invalid reward extension field name")
		}
		for _, reserved := range rewardReservedKeys {
			if strings.EqualFold(rewardKeyIdentity(key), rewardKeyIdentity(reserved)) {
				return errors.New("reward extension collides with reserved field")
			}
		}
		if len(raw) > maxBytes || total > maxBytes-len(key)-len(raw) ||
			!validRewardExtensionValue(raw) {
			return errors.New("invalid or oversized reward extension value")
		}
		total += len(key) + len(raw)
	}
	return nil
}

func validRewardExtensionValue(raw json.RawMessage) bool {
	if !jsontext.Value(raw).IsValid(jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false)) {
		return false
	}
	d := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	for {
		if _, err := d.ReadToken(); err != nil {
			return errors.Is(err, io.EOF)
		}
		if d.StackDepth() > maxRewardExtensionDepth {
			return false
		}
	}
}

func encodeRewardExtensions(fields map[string]json.RawMessage) (string, error) {
	if err := validateRewardExtensions(fields, maxRewardExtensionWireBytes); err != nil {
		return "", err
	}
	if len(fields) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return "", errors.New("invalid reward extension object")
	}
	// Normalize whitespace, string escapes and object member order, but never
	// round large integers or floats to IEEE 754. Preserve number spellings.
	value := jsontext.Value(encoded)
	if err := value.Format(jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false),
		jsontext.ReorderRawObjects(true), jsontext.CanonicalizeRawInts(false), jsontext.CanonicalizeRawFloats(false)); err != nil {
		return "", errors.New("invalid reward extension object")
	}
	// Bound the canonical result too, including any string formatting growth.
	if len(value) > 2*maxRewardExtensionBytes {
		return "", errors.New("oversized canonical reward extension object")
	}
	var canonical map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(value), &canonical); err != nil {
		return "", errors.New("invalid canonical reward extension object")
	}
	if err := validateRewardExtensions(canonical, maxRewardExtensionBytes); err != nil {
		return "", err
	}
	return string(value), nil
}

// RewardExtensions returns a fresh copy of policy-specific top-level fields.
// A zero reward or reward without extensions returns nil.
func (r AccountReward) RewardExtensions() (map[string]json.RawMessage, error) {
	if r.extensionJSON == "" {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := DecodeStrict(strings.NewReader(r.extensionJSON), &fields); err != nil {
		return nil, errors.New("invalid stored reward extensions")
	}
	if err := validateRewardExtensions(fields, maxRewardExtensionBytes); err != nil {
		return nil, err
	}
	return fields, nil
}

// WithRewardExtensions returns a new comparable reward with verified extension
// custody. The input map and byte slices are not retained. An empty map clears
// the extensions and restores the original zero semantics.
func (r AccountReward) WithRewardExtensions(fields map[string]json.RawMessage) (AccountReward, error) {
	value, err := encodeRewardExtensions(fields)
	if err != nil {
		return AccountReward{}, err
	}
	r.extensionJSON = value
	return r, nil
}

func (r *AccountReward) UnmarshalJSON(data []byte) error {
	if jsontext.Value(data).Kind() != '{' {
		return errors.New("reward must be an object")
	}
	var all map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(data), &all); err != nil {
		return errors.New("invalid reward object")
	}
	known := make(map[string]json.RawMessage)
	extensions := make(map[string]json.RawMessage)
	for key, raw := range all {
		if rewardKnownKey(key) {
			known[key] = raw
		} else {
			extensions[key] = raw
		}
	}
	extensionJSON, err := encodeRewardExtensions(extensions)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(known)
	if err != nil {
		return errors.New("invalid reward fields")
	}
	var value accountRewardWire
	if err := DecodeStrict(bytes.NewReader(encoded), &value); err != nil {
		return errors.New("invalid typed reward fields")
	}
	*r = AccountReward(value)
	r.extensionJSON = extensionJSON
	return nil
}

func (r AccountReward) MarshalJSON() ([]byte, error) {
	extensions, err := r.RewardExtensions()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(accountRewardWire(r))
	if err != nil || len(extensions) == 0 {
		return encoded, err
	}
	var fields map[string]json.RawMessage
	if err := DecodeStrict(bytes.NewReader(encoded), &fields); err != nil {
		return nil, errors.New("invalid typed reward fields")
	}
	for key, raw := range extensions {
		fields[key] = raw
	}
	return json.Marshal(fields)
}
