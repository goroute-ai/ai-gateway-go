package domain

import "testing"

func TestReasoningEffortHelpers(t *testing.T) {
	tests := []struct {
		effort   string
		disabled bool
		active   bool
	}{
		{effort: "", disabled: false, active: false},
		{effort: "   ", disabled: false, active: false},
		{effort: "none", disabled: true, active: false},
		{effort: "NONE", disabled: true, active: false},
		{effort: "off", disabled: true, active: false},
		{effort: " disabled ", disabled: true, active: false},
		{effort: "minimal", disabled: false, active: true},
		{effort: "low", disabled: false, active: true},
		{effort: "medium", disabled: false, active: true},
		{effort: "high", disabled: false, active: true},
		{effort: "max", disabled: false, active: true},
	}
	for _, tc := range tests {
		if got := IsReasoningEffortDisabled(tc.effort); got != tc.disabled {
			t.Errorf("IsReasoningEffortDisabled(%q) = %v, want %v", tc.effort, got, tc.disabled)
		}
		if got := HasActiveReasoningEffort(tc.effort); got != tc.active {
			t.Errorf("HasActiveReasoningEffort(%q) = %v, want %v", tc.effort, got, tc.active)
		}
	}
}
