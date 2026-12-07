// Package client provides a thin, zero-server-dependency HTTP, SSE, and WebSocket
// client for remote GoRoute AI Gateway instances.
//
// Unlike the root pkg/gateway package (which supports embedded in-process gateway
// servers backed by storage, routing, and telemetry subsystems), pkg/gateway/client
// depends only on the Go standard library and github.com/coder/websocket.
//
// Client instances are safe for concurrent use by multiple goroutines. All monetary
// budget, spend, and cost fields use exact 64-bit integer micro-dollars
// ($1.00 = 1,000,000 µ$). Allowlist slices use tri-state semantics where nil inherits
// parent scope and an empty non-nil slice ([]string{}) denies all.
package client
