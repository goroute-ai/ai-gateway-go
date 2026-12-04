package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// ErrTrailingJSONData indicates that a single-value JSON request body contained
// more than one top-level JSON value (for example `{"a":1}{"b":2}`).
var ErrTrailingJSONData = errors.New("request body must contain exactly one JSON value")

// decodeSingleJSONValue decodes exactly one JSON value from r into dst. It
// rejects trailing non-whitespace data so every single-value endpoint accepts
// and rejects the same payloads regardless of admin_strict_json mode.
func decodeSingleJSONValue(r io.Reader, dst any, disallowUnknown bool) error {
	if r == nil {
		return io.EOF
	}
	dec := json.NewDecoder(r)
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return ErrTrailingJSONData
		}
		return err
	}
	return nil
}

// isMaxBytesError reports whether err was produced by http.MaxBytesReader.
func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}

// decodeOptionalSingleJSONValue behaves like decodeSingleJSONValue but treats a
// completely empty body (io.EOF on the first value) as an empty request.
func decodeOptionalSingleJSONValue(r io.Reader, dst any) error {
	err := decodeSingleJSONValue(r, dst, false)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
