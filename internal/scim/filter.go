package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

var (
	scimEqFilterRe     = regexp.MustCompile(`^\s*([a-zA-Z0-9_.\[\]"\s=]+?)\s+[eE][qQ]\s+(?:"([^"]*)"|(true|false))\s*$`)
	scimMemberFilterRe = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)
)

// ParseEqFilter parses an RFC 7644 equality filter expression (`attr eq "val"` or `attr eq true|false`).
func ParseEqFilter(filter string) (attr, val string, ok bool) {
	m := scimEqFilterRe.FindStringSubmatch(filter)
	if len(m) != 4 {
		return "", "", false
	}
	attr = strings.ToLower(strings.TrimSpace(m[1]))
	if m[3] != "" {
		val = strings.ToLower(m[3])
	} else {
		val = m[2]
	}
	return attr, val, true
}

// UserMatchesFilter reports whether user u satisfies the parsed SCIM equality filter.
func UserMatchesFilter(u *domain.User, attr, val string) bool {
	if u == nil {
		return false
	}
	switch {
	case attr == "username" || attr == "emails.value" || strings.HasPrefix(attr, "emails["):
		return strings.EqualFold(u.Email, val)
	case attr == "externalid":
		return u.SCIMExternalID != "" && u.SCIMExternalID == val
	case attr == "id":
		return u.ID == val
	case attr == "active":
		active := u.IsActive && u.SCIMActive
		return strconv.FormatBool(active) == strings.ToLower(val)
	case attr == "displayname":
		return strings.EqualFold(u.Name, val)
	default:
		return false
	}
}

// GroupMatchesFilter reports whether team t satisfies the parsed SCIM equality filter.
func GroupMatchesFilter(t *domain.Team, attr, val string) bool {
	if t == nil {
		return false
	}
	switch attr {
	case "displayname":
		return t.Name == val || strings.EqualFold(t.Name, val)
	case "id":
		return t.ID == val
	default:
		return false
	}
}

// ExtractMemberFilterValue parses `members[value eq "<id>"]` PATCH paths.
func ExtractMemberFilterValue(path string) (string, bool) {
	m := scimMemberFilterRe.FindStringSubmatch(strings.TrimSpace(path))
	if len(m) != 2 {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}

// ParsePaginationQuery extracts 1-based RFC 7644 startIndex and bounded count values.
func ParsePaginationQuery(rawStartIndex, rawCount string) (startIndex, count int) {
	startIndex = 1
	if s := strings.TrimSpace(rawStartIndex); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v >= 1 {
			startIndex = v
		}
	}
	count = 100
	if s := strings.TrimSpace(rawCount); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			count = min(max(v, 0), 500)
		}
	}
	return startIndex, count
}

// PaginateSlice slices items according to 1-based SCIM startIndex and count.
func PaginateSlice[T any](items []T, startIndex, count int) (total, normStart int, page []T) {
	total = len(items)
	if startIndex < 1 {
		startIndex = 1
	}
	if count < 0 {
		count = 0
	}
	if count > 500 {
		count = 500
	}
	offset := startIndex - 1
	if offset >= total || count == 0 {
		return total, startIndex, nil
	}
	end := min(offset+count, total)
	return total, startIndex, items[offset:end]
}

func filterAndPaginateList[T, R any](
	items []T,
	filterStr string,
	startIndex, count int,
	inOrg func(T) bool,
	matches func(T, string, string) bool,
	convert func(T) R,
) (ListResponse, *Error) {
	trimmed := strings.TrimSpace(filterStr)
	var attr, val string
	if trimmed != "" {
		var ok bool
		attr, val, ok = ParseEqFilter(trimmed)
		if !ok {
			return ListResponse{}, &Error{
				StatusCode: http.StatusBadRequest,
				SCIMType:   ErrorTypeInvalidFilter,
				Detail:     fmt.Sprintf("unsupported SCIM filter %q", trimmed),
			}
		}
	}
	var matched []T
	for _, item := range items {
		if !inOrg(item) {
			continue
		}
		if trimmed == "" || matches(item, attr, val) {
			matched = append(matched, item)
		}
	}
	total, normStart, page := PaginateSlice(matched, startIndex, count)
	resources := make([]R, 0, len(page))
	for _, item := range page {
		resources = append(resources, convert(item))
	}
	return ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   normStart,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}, nil
}

// ExtractMemberIDs returns deduplicated, trimmed member IDs from refs.
func ExtractMemberIDs(refs []MemberRef) []string {
	seen := make(map[string]struct{}, len(refs))
	var out []string
	for _, r := range refs {
		id := strings.TrimSpace(r.Value)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

// MergeMemberIDs appends unique member IDs from add onto existing.
func MergeMemberIDs(existing []string, add []MemberRef) []string {
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, id := range existing {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, r := range add {
		id := strings.TrimSpace(r.Value)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

// RemoveMemberIDs filters out any ID present in rem from existing.
func RemoveMemberIDs(existing []string, rem []MemberRef) []string {
	drop := make(map[string]struct{}, len(rem))
	for _, r := range rem {
		id := strings.TrimSpace(r.Value)
		if id != "" {
			drop[id] = struct{}{}
		}
	}
	var out []string
	for _, id := range existing {
		if _, ok := drop[id]; !ok {
			out = append(out, id)
		}
	}
	return out
}

// ParseBool parses a JSON boolean or string-encoded `"true"`/`"false"` SCIM value.
func ParseBool(raw json.RawMessage) (bool, error) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, errors.New("invalid boolean value")
}

// FormatTime formats t as UTC RFC3339 or returns empty string for the zero time.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
