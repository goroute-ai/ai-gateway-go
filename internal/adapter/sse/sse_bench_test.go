package sse

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type discardSSEWriter struct {
	hdr http.Header
}

func (d *discardSSEWriter) Header() http.Header         { return d.hdr }
func (d *discardSSEWriter) Write(p []byte) (int, error) { return io.Discard.Write(p) }
func (d *discardSSEWriter) WriteHeader(int)             {}
func (d *discardSSEWriter) Flush()                      {}

func BenchmarkSSE_ReadEvents(b *testing.B) {
	stream := strings.Repeat("data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"token\"}}]}\n\n", 16) + "data: [DONE]\n\n"
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := ReadEvents(strings.NewReader(stream), func(Event) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSSE_WriteChunk(b *testing.B) {
	w := &discardSSEWriter{hdr: make(http.Header)}
	sw, err := NewWriter(w)
	if err != nil {
		b.Fatal(err)
	}
	chunk := &domain.CanonicalStreamChunk{
		ID:      "chatcmpl-bench",
		Object:  "chat.completion.chunk",
		Created: 1700000000,
		Model:   "gpt-4o-mini",
		Choices: []domain.CanonicalStreamChoice{{
			Index: 0,
			Delta: domain.CanonicalStreamDelta{Content: "hello world"},
		}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := sw.WriteChunk(chunk); err != nil {
			b.Fatal(err)
		}
	}
}
