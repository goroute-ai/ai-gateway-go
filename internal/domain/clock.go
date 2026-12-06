package domain

import "time"

// Clock returns the current timestamp for deterministic time-sensitive operations.
type Clock func() time.Time

// NowUTC invokes c if non-nil and normalizes the timestamp to UTC; otherwise it returns time.Now().UTC().
func (c Clock) NowUTC() time.Time {
	if c != nil {
		return c().UTC()
	}
	return time.Now().UTC()
}
