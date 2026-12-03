package storage

import "strings"

func isTerminalBatchStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "cancelled", "expired":
		return true
	default:
		return false
	}
}
