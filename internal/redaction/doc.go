// Package redaction provides shared secret, PII, URL, error, and structured
// audit-payload scrubbing helpers for GoRoute AI Gateway.
//
// It sits at the base of the internal dependency graph so logging, HTTP
// handlers, storage repositories, and protocol adapters can sanitize sensitive
// strings and nested maps consistently without introducing import cycles.
package redaction
