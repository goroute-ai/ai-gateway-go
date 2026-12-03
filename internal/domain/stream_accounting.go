package domain

import "time"

// Stream accounting session lifecycle statuses.
const (
	StreamAccountingStarted   = "request_started"
	StreamAccountingSettled   = "request_settled"
	StreamAccountingAbandoned = "abandoned"
)

// StreamAccountingSession persists the lifecycle of one streaming request independently
// from client delivery, allowing partial or abandoned usage to be recovered after a crash.
type StreamAccountingSession struct {
	RequestID              string       `json:"request_id"`
	OrgID                  string       `json:"org_id"`
	TeamID                 string       `json:"team_id,omitempty"`
	UserID                 string       `json:"user_id,omitempty"`
	VirtualKeyID           string       `json:"virtual_key_id,omitempty"`
	Endpoint               string       `json:"endpoint"`
	RequestedModel         string       `json:"requested_model"`
	WinningDeploymentID    string       `json:"winning_deployment_id,omitempty"`
	Provider               ProviderType `json:"provider,omitempty"`
	CandidateDeploymentIDs []string     `json:"candidate_deployment_ids,omitempty"`
	Status                 string       `json:"status"`
	ReservationTokens      int          `json:"reservation_tokens"`
	Usage                  TokenUsage   `json:"usage"`
	CostMicros             int64        `json:"cost_micros"`
	StatusCode             int          `json:"status_code,omitempty"`
	ErrorCode              string       `json:"error_code,omitempty"`
	CreatedAt              time.Time    `json:"created_at"`
	UpdatedAt              time.Time    `json:"updated_at"`
	SettledAt              *time.Time   `json:"settled_at,omitempty"`
}
