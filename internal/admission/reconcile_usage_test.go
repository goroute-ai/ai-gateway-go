package admission

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestSanitizeReconciledTokenUsage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		in          int
		out         int
		wantIn      int
		wantOut     int
		wantTotal   int
		wantAnomaly bool
	}{
		{
			name:        "valid positive usage produces no anomaly",
			in:          10,
			out:         5,
			wantIn:      10,
			wantOut:     5,
			wantTotal:   15,
			wantAnomaly: false,
		},
		{
			name:        "zero usage produces no anomaly",
			in:          0,
			out:         0,
			wantIn:      0,
			wantOut:     0,
			wantTotal:   0,
			wantAnomaly: false,
		},
		{
			name:        "negative prompt tokens flagged as anomaly",
			in:          -5,
			out:         10,
			wantIn:      0,
			wantOut:     10,
			wantTotal:   10,
			wantAnomaly: true,
		},
		{
			name:        "negative completion tokens flagged as anomaly",
			in:          10,
			out:         -3,
			wantIn:      10,
			wantOut:     0,
			wantTotal:   10,
			wantAnomaly: true,
		},
		{
			name:        "overflowing sum flagged as anomaly",
			in:          domain.MaxSafeTokenCount,
			out:         1,
			wantIn:      domain.MaxSafeTokenCount,
			wantOut:     1,
			wantTotal:   domain.MaxSafeTokenCount,
			wantAnomaly: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, anomaly := sanitizeReconciledTokenUsage(tc.in, tc.out)
			if anomaly != tc.wantAnomaly {
				t.Fatalf("anomaly = %v, want %v (got=%+v)", anomaly, tc.wantAnomaly, got)
			}
			if got.PromptTokens != tc.wantIn || got.CompletionTokens != tc.wantOut || got.TotalTokens != tc.wantTotal {
				t.Fatalf("usage = %+v, want prompt=%d completion=%d total=%d", got, tc.wantIn, tc.wantOut, tc.wantTotal)
			}
		})
	}
}
