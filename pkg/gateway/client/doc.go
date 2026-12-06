// Package client provides a thin, zero-server-dependency HTTP, SSE, and WebSocket
// client for remote GoRoute AI Gateway instances.
//
// Unlike the root pkg/gateway package (which supports embedded in-process gateway
// servers backed by storage, routing, and telemetry subsystems), pkg/gateway/client
// depends only on the Go standard library and github.com/coder/websocket.
package client
