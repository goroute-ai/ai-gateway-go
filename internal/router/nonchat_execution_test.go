package router

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type panicAfterNDoneCtx struct {
	context.Context
	panicAt  int32
	calls    atomic.Int32
	panicVal string
}

func (c *panicAfterNDoneCtx) Done() <-chan struct{} {
	if c.calls.Add(1) >= c.panicAt {
		panic(c.panicVal)
	}
	return c.Context.Done()
}

func TestRelayCompletionStream_PanicRecovery(t *testing.T) {
	t.Parallel()

	const rawPanicMsg = "sensitive-relay-panic-sentinel"

	tests := []struct {
		name           string
		sendFirstChunk bool
		panicAtDone    int32
		wantText       string
		wantIn         int
		wantOut        int
	}{
		{
			name:           "panic before first chunk finalizes and closes channel",
			sendFirstChunk: false,
			panicAtDone:    1,
		},
		{
			name:           "panic after chunk 1 preserves usage finalizes and closes channel",
			sendFirstChunk: true,
			panicAtDone:    3,
			wantText:       "hello",
			wantIn:         14,
			wantOut:        6,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			inCh := make(chan domain.CanonicalStreamChunk, 4)
			outCh := make(chan domain.CanonicalStreamChunk, 16)
			if tc.sendFirstChunk {
				inCh <- domain.CanonicalStreamChunk{
					ID:     "cmpl-1",
					Object: "text_completion",
					Choices: []domain.CanonicalStreamChoice{
						{Index: 0, Delta: domain.CanonicalStreamDelta{Content: tc.wantText}},
					},
					Usage: &domain.TokenUsage{PromptTokens: tc.wantIn, CompletionTokens: tc.wantOut, TotalTokens: tc.wantIn + tc.wantOut},
				}
			}

			baseCtx, baseCancel := context.WithCancel(t.Context())
			var cancelCalled atomic.Bool
			depCancel := func() {
				cancelCalled.Store(true)
				baseCancel()
			}
			pCtx := &panicAfterNDoneCtx{
				Context:  baseCtx,
				panicAt:  tc.panicAtDone,
				panicVal: rawPanicMsg,
			}

			var (
				finalized   atomic.Bool
				gotIn       int
				gotOut      int
				gotFinalErr error
			)
			finalize := func(inTok, outTok int, _ int64, streamErr error) {
				gotIn = inTok
				gotOut = outTok
				gotFinalErr = streamErr
				finalized.Store(true)
			}

			go relayCompletionStream(
				pCtx,
				depCancel,
				&domain.Deployment{ID: "dep-completion-relay"},
				time.Now(),
				inCh,
				outCh,
				finalize,
			)

			var gotText strings.Builder
			var gotChunkErr error
			for chunk := range outCh {
				if chunk.Err != nil {
					gotChunkErr = chunk.Err
					continue
				}
				for _, ch := range chunk.Choices {
					gotText.WriteString(ch.Delta.Content)
				}
			}

			if !finalized.Load() {
				t.Fatal("expected finalizeStream to run before outCh closed")
			}
			if !cancelCalled.Load() {
				t.Fatal("expected depCancel to be called on panic recovery")
			}
			if gotText.String() != tc.wantText {
				t.Fatalf("emitted text = %q, want %q", gotText.String(), tc.wantText)
			}
			if gotIn != tc.wantIn || gotOut != tc.wantOut {
				t.Fatalf("finalized usage = (%d, %d), want (%d, %d)", gotIn, gotOut, tc.wantIn, tc.wantOut)
			}
			for _, pair := range []struct {
				label string
				err   error
			}{
				{label: "chunk error", err: gotChunkErr},
				{label: "finalize error", err: gotFinalErr},
			} {
				if pair.err == nil {
					t.Fatalf("expected non-nil %s", pair.label)
				}
				var gwErr *domain.GatewayError
				if !errors.As(pair.err, &gwErr) || gwErr.StatusCode != http.StatusInternalServerError || gwErr.Code != "internal_error" {
					t.Fatalf("%s = %v, want 500 internal_error GatewayError", pair.label, pair.err)
				}
				if strings.Contains(pair.err.Error(), rawPanicMsg) || strings.Contains(gwErr.Message, rawPanicMsg) {
					t.Fatalf("%s leaked raw panic text: %v", pair.label, pair.err)
				}
			}
		})
	}
}
