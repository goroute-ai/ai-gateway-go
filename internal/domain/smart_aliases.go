package domain

import "slices"

var smartAliases = []string{"auto", "fast", "reasoning", "coding"}

// IsSmartAlias reports whether name is one of the built-in intelligent routing aliases
// that bypass single-model name checks at ingress (their resolved concrete models are
// still validated against Organization Subscriptions and Policies).
func IsSmartAlias(name string) bool {
	return slices.Contains(smartAliases, name)
}

// SmartAliases returns a defensive copy of the built-in intelligent routing aliases.
func SmartAliases() []string {
	return slices.Clone(smartAliases)
}
