package domain

import "time"

// Stream accounting session lifecycle statuses.
const (
	StreamAccountingStarted         = "request_started"
	StreamAccountingSettled         = "request_settled"
	StreamAccountingSettledAdjusted = "settled_adjusted"
	StreamAccountingAbandoned       = "abandoned"
)

// StreamSettlementAction describes how a stream settlement affected billing.
type StreamSettlementAction string

const (
	// StreamSettlementFullCharge bills the full authoritative stream cost.
	StreamSettlementFullCharge StreamSettlementAction = "full_charge"
	// StreamSettlementAdjustment bills the net difference after an earlier abandoned-stream recovery.
	StreamSettlementAdjustment StreamSettlementAction = "adjustment"
	// StreamSettlementAlreadySettled means the stream was already settled and must not be billed again.
	StreamSettlementAlreadySettled StreamSettlementAction = "already_settled"
)

// StreamSettlement is the exactly-once billing decision returned by SettleStreamAccounting.
// DeltaMicros is the only amount that may be charged for this settlement attempt; it may be
// negative when a recovered reservation exceeded the authoritative actual cost.
type StreamSettlement struct {
	Action          StreamSettlementAction
	SettlementID    string
	DeltaMicros     int64
	RecoveredMicros int64
}

// StreamAccountingSession persists the lifecycle of one streaming request independently
// from client delivery, allowing partial or abandoned usage to be recovered after a crash.
type StreamAccountingSession struct {
	RequestID                string       `json:"request_id"`
	OrgID                    string       `json:"org_id"`
	TeamID                   string       `json:"team_id,omitempty"`
	UserID                   string       `json:"user_id,omitempty"`
	VirtualKeyID             string       `json:"virtual_key_id,omitempty"`
	Endpoint                 string       `json:"endpoint"`
	RequestedModel           string       `json:"requested_model"`
	WinningDeploymentID      string       `json:"winning_deployment_id,omitempty"`
	Provider                 ProviderType `json:"provider,omitempty"`
	CandidateDeploymentIDs   []string     `json:"candidate_deployment_ids,omitempty"`
	Status                   string       `json:"status"`
	ReservationTokens        int          `json:"reservation_tokens"`
	Usage                    TokenUsage   `json:"usage"`
	CostMicros               int64        `json:"cost_micros"`
	SettlementID             string       `json:"settlement_id,omitempty"`
	RecoveredEstimatedMicros int64        `json:"recovered_estimated_micros,omitempty"`
	StatusCode               int          `json:"status_code,omitempty"`
	ErrorCode                string       `json:"error_code,omitempty"`
	CreatedAt                time.Time    `json:"created_at"`
	UpdatedAt                time.Time    `json:"updated_at"`
	SettledAt                *time.Time   `json:"settled_at,omitempty"`
}
