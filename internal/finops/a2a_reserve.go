package finops

import (
	"os"
	"strconv"
	"strings"
)

// DefaultA2AReserveMicros is the conservative per-invocation budget reservation
// applied to unpriced A2A agents when attested zero-cost admission is unavailable.
// It is $0.01 and can be overridden with GATEWAY_FINOPS_A2A_DEFAULT_RESERVE_MICROS.
const DefaultA2AReserveMicros int64 = 10_000

// A2ADefaultReserveMicros returns the configured conservative A2A reservation floor.
// Non-positive or invalid overrides fall back to DefaultA2AReserveMicros.
func A2ADefaultReserveMicros() int64 {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_FINOPS_A2A_DEFAULT_RESERVE_MICROS"))
	if raw == "" {
		return DefaultA2AReserveMicros
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		return DefaultA2AReserveMicros
	}
	return parsed
}
