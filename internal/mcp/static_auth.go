package mcp

import "strings"

// HasExplicitStaticCredential reports whether static headers contain an explicit
// upstream credential rather than only routing or metadata headers.
func HasExplicitStaticCredential(headers map[string]string) bool {
	for name, value := range headers {
		if strings.TrimSpace(value) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token":
			return true
		}
	}
	return false
}
