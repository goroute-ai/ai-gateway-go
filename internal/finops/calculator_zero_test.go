package finops

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestIsAttestedZeroCost(t *testing.T) {
	cases := []struct {
		name string
		gm   *domain.GlobalModel
		want bool
	}{
		{name: "nil", gm: nil, want: false},
		{
			name: "verified_zero_with_provenance",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "ollama-local-attested",
			},
			want: true,
		},
		{
			name: "custom_zero_with_provenance",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusCustom,
				PricingProvenanceSource: "internal-gpu-pool",
			},
			want: true,
		},
		{
			name: "verified_zero_missing_provenance",
			gm: &domain.GlobalModel{
				PricingStatus: domain.PricingStatusVerified,
			},
			want: false,
		},
		{
			name: "unknown_status_zero",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusUnknown,
				PricingProvenanceSource: "somewhere",
			},
			want: false,
		},
		{
			name: "non_zero_input_rate",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "https://openai.com/api/pricing/",
				InputCostMicrosPer1M:    1,
			},
			want: false,
		},
		{
			name: "non_zero_audio_stt_rate",
			gm: &domain.GlobalModel{
				PricingStatus:               domain.PricingStatusVerified,
				PricingProvenanceSource:     "https://openai.com/api/pricing/",
				AudioSTTCostMicrosPerSecond: 100,
			},
			want: false,
		},
		{
			name: "non_zero_modality_json",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusVerified,
				PricingProvenanceSource: "custom",
				ModalityPricingJSON:     map[string]any{"video_per_sec": 500},
			},
			want: false,
		},
		{
			name: "negative_rate_rejected",
			gm: &domain.GlobalModel{
				PricingStatus:           domain.PricingStatusCustom,
				PricingProvenanceSource: "custom",
				OutputCostMicrosPer1M:   -1,
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAttestedZeroCost(tc.gm); got != tc.want {
				t.Fatalf("IsAttestedZeroCost() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWithoutBudgetLimitsAndDescriptorBudgets(t *testing.T) {
	id := &domain.IdentityContext{
		OrgID:                     "org-1",
		TeamID:                    "team-1",
		VirtualKeyID:              "vk-1",
		KeyRPMLimit:               5,
		KeyTPMLimit:               1000,
		KeyMaxBudgetMicros:        100,
		TeamMaxBudgetMicros:       200,
		UserMaxBudgetMicros:       300,
		OrgMaxBudgetMicros:        400,
		ProjectMaxBudgetMicros:    500,
		TeamMemberMaxBudgetMicros: 600,
	}
	stripped := WithoutBudgetLimits(id)
	if stripped.KeyMaxBudgetMicros != 0 || stripped.TeamMaxBudgetMicros != 0 ||
		stripped.UserMaxBudgetMicros != 0 || stripped.OrgMaxBudgetMicros != 0 ||
		stripped.ProjectMaxBudgetMicros != 0 || stripped.TeamMemberMaxBudgetMicros != 0 {
		t.Fatalf("expected all budget fields cleared, got %+v", stripped)
	}
	if stripped.KeyRPMLimit != 5 || stripped.KeyTPMLimit != 1000 || stripped.OrgID != "org-1" {
		t.Fatalf("expected non-budget limits and identity preserved, got %+v", stripped)
	}
	if id.KeyMaxBudgetMicros != 100 {
		t.Fatalf("expected original IdentityContext not mutated")
	}

	descs := []domain.RateLimitDescriptor{
		{PolicyID: "budget-only", MaxBudgetMicros: 100},
		{PolicyID: "mixed", MaxBudgetMicros: 100, RPMLimit: 10},
		{PolicyID: "rpm-only", RPMLimit: 20},
	}
	out := WithoutDescriptorBudgets(descs)
	if len(out) != 2 {
		t.Fatalf("expected 2 non-budget descriptors retained, got %d (%+v)", len(out), out)
	}
	for _, d := range out {
		if d.MaxBudgetMicros != 0 {
			t.Fatalf("expected MaxBudgetMicros=0, got %+v", d)
		}
	}
	if descs[1].MaxBudgetMicros != 100 {
		t.Fatalf("expected original descriptor slice not mutated")
	}
}
