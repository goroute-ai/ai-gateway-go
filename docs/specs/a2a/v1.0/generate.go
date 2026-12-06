// Package a2aspec hosts official A2A v1.0 protocol buffer definitions and code generation directives.
package a2aspec

//go:generate protoc --experimental_allow_proto3_optional -I=. -I=../../third_party --go_out=../../../.. --go_opt=module=github.com/goroute-ai/ai-gateway-go a2a.proto
// After regenerating internal/a2a/pb/a2a.pb.go, refresh a2a.proto.sha256 from the repository root:
//   shasum -a 256 docs/specs/a2a/v1.0/a2a.proto internal/a2a/pb/a2a.pb.go > docs/specs/a2a/v1.0/a2a.proto.sha256
