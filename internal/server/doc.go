// Package server implements the GoRoute AI Gateway HTTP server, Chi router,
// OpenAI/Anthropic/MCP/A2A data-plane handlers, and tenant-scoped admin APIs.
//
// Data-plane handlers apply streaming progress write-deadlines, detach
// post-response spend persistence with bounded timeouts (semantic cache, audio,
// and realtime paths), and coordinate idempotent ordered Shutdown across
// background workers, late hedge drains, spend flushing, soft-budget webhook
// delivery, SIEM audit sinks, telemetry export, and owned cache Redis clients.
package server
