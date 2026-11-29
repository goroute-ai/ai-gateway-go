package domain

import "time"

// KEKState tracks the authoritative active Vault KEK fingerprint across replicas.
// It stores only the non-secret SHA-256 fingerprint prefix, never raw key bytes.
type KEKState struct {
	ActiveFingerprint string    `json:"active_fingerprint"`
	Version           int       `json:"version"`
	RotatedAt         time.Time `json:"rotated_at"`
	RotatedBy         string    `json:"rotated_by"`
}
