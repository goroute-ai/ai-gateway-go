package adapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// MarshalJSONWithExtra marshals base as a JSON object and appends sorted keys
// from extra that are neither in denied nor already present at the top level of
// base. It scans only top-level key names so nested arrays and objects (such as
// messages and tools) are never decoded or re-encoded.
func MarshalJSONWithExtra(base any, extra map[string]any, denied ...string) ([]byte, error) {
	raw, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	if len(extra) == 0 {
		return raw, nil
	}
	candidates := make([]string, 0, len(extra))
	for k := range extra {
		if !slices.Contains(denied, k) {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 0 {
		return raw, nil
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, errors.New("expected JSON object payload")
	}

	toInsert, hasBaseFields, err := filterMissingTopLevelKeys(trimmed, candidates)
	if err != nil {
		return nil, err
	}
	if len(toInsert) == 0 {
		return raw, nil
	}
	slices.Sort(toInsert)

	var buf bytes.Buffer
	buf.Grow(len(trimmed) + 64*len(toInsert))
	buf.Write(trimmed[:len(trimmed)-1])

	enc := json.NewEncoder(&buf)
	for i, k := range toInsert {
		if hasBaseFields || i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeInlineJSON(&buf, enc, k); err != nil {
			return nil, fmt.Errorf("encode extra key %q: %w", k, err)
		}
		buf.WriteByte(':')
		if err := encodeInlineJSON(&buf, enc, extra[k]); err != nil {
			return nil, fmt.Errorf("encode extra value %q: %w", k, err)
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func encodeInlineJSON(buf *bytes.Buffer, enc *json.Encoder, v any) error {
	if err := enc.Encode(v); err != nil {
		return err
	}
	if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
		buf.Truncate(len(b) - 1)
	}
	return nil
}

// filterMissingTopLevelKeys returns the subset of candidates not present as
// top-level keys in obj (a JSON object slice), along with whether obj has at
// least one member.
func filterMissingTopLevelKeys(obj []byte, candidates []string) ([]string, bool, error) {
	i := skipJSONSpace(obj, 1)
	end := len(obj) - 1
	if i >= end {
		return candidates, false, nil
	}
	hasFields := false
	for i < end {
		i = skipJSONSpace(obj, i)
		keyEnd, err := scanJSONStringEnd(obj, i)
		if err != nil {
			return nil, false, err
		}
		key, err := decodeJSONKey(obj[i:keyEnd])
		if err != nil {
			return nil, false, err
		}
		hasFields = true
		if idx := slices.Index(candidates, key); idx >= 0 {
			candidates = slices.Delete(candidates, idx, idx+1)
			if len(candidates) == 0 {
				return nil, true, nil
			}
		}
		i = skipJSONSpace(obj, keyEnd)
		if i >= end || obj[i] != ':' {
			return nil, false, errors.New("expected ':' after JSON object key")
		}
		i, err = skipJSONValue(obj, i+1)
		if err != nil {
			return nil, false, err
		}
		i = skipJSONSpace(obj, i)
		if i < end && obj[i] == ',' {
			i++
			continue
		}
		break
	}
	return candidates, hasFields, nil
}

func skipJSONSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONStringEnd(data []byte, start int) (int, error) {
	if start >= len(data) || data[start] != '"' {
		return 0, errors.New("expected JSON string")
	}
	for i := start + 1; i < len(data); i++ {
		if data[i] == '\\' {
			i++
			continue
		}
		if data[i] == '"' {
			return i + 1, nil
		}
	}
	return 0, errors.New("unterminated JSON string")
}

func decodeJSONKey(rawKey []byte) (string, error) {
	inner := rawKey[1 : len(rawKey)-1]
	if !bytes.ContainsRune(inner, '\\') {
		return string(inner), nil
	}
	var decoded string
	if err := json.Unmarshal(rawKey, &decoded); err != nil {
		return "", fmt.Errorf("decode JSON key: %w", err)
	}
	return decoded, nil
}

func skipJSONValue(data []byte, start int) (int, error) {
	i := skipJSONSpace(data, start)
	if i >= len(data) {
		return 0, errors.New("unexpected end of JSON value")
	}
	switch data[i] {
	case '"':
		return scanJSONStringEnd(data, i)
	case '{', '[':
		return skipJSONContainer(data, i)
	default:
		for i < len(data) {
			switch data[i] {
			case ' ', '\t', '\r', '\n', ',', '}', ']':
				return i, nil
			}
			i++
		}
		return i, nil
	}
}

func skipJSONContainer(data []byte, start int) (int, error) {
	depth := 0
	for i := start; i < len(data); i++ {
		switch data[i] {
		case '"':
			end, err := scanJSONStringEnd(data, i)
			if err != nil {
				return 0, err
			}
			i = end - 1
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, nil
			}
		}
	}
	return 0, errors.New("unterminated JSON container")
}
