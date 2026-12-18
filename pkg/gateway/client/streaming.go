package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	clientScannerInitCap   = 64 * 1024
	clientScannerMaxPooled = 256 * 1024
)

var clientScannerBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, clientScannerInitCap)
		return &b
	},
}

func getClientScannerBuf() *[]byte {
	return clientScannerBufPool.Get().(*[]byte)
}

func putClientScannerBuf(p *[]byte) {
	if p == nil || cap(*p) > clientScannerMaxPooled {
		return
	}
	*p = (*p)[:cap(*p)]
	clientScannerBufPool.Put(p)
}

type streamChunkFrame struct {
	Model   string `json:"model"`
	Choices []struct {
		Delta struct {
			Content string `json:"content,omitempty"`
		} `json:"delta"`
	} `json:"choices"`
	Usage *UsageInfo      `json:"usage,omitempty"`
	Error json.RawMessage `json:"error"`
}

// StreamChat executes a streaming SSE chat completion (`stream: true`), invoking onDelta
// for each text token as it arrives and returning the aggregated ChatResult.
func (c *Client) StreamChat(ctx context.Context, model, userPrompt string, onDelta func(delta string) error, opts ...RequestOption) (*ChatResult, error) {
	pubReq := ChatRequest{
		Model:  model,
		Stream: true,
		Messages: []Message{
			{Role: "user", Content: userPrompt},
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&pubReq)
		}
	}
	pubReq.ExtraParams = maps.Clone(pubReq.ExtraParams)
	pubReq.Metadata = maps.Clone(pubReq.Metadata)
	pubReq.Messages = slices.Clone(pubReq.Messages)

	bodyBytes, err := json.Marshal(buildChatWireRequest(pubReq, true))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := ReadErrorBody(resp.Body)
		return nil, fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return readChatSSEStream(resp.Body, resp.Header, onDelta)
}

func readChatSSEStream(body io.Reader, hdr http.Header, onDelta func(delta string) error) (*ChatResult, error) {
	var fullText strings.Builder
	var lastModel string
	var usage UsageInfo

	scanner := bufio.NewScanner(body)
	bufPtr := getClientScannerBuf()
	defer putClientScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], 2*1024*1024)
	for scanner.Scan() {
		payload, ok, done := nextSSEDataPayload(scanner.Text())
		if done {
			break
		}
		if !ok {
			continue
		}
		var frame streamChunkFrame
		if err := json.Unmarshal([]byte(payload), &frame); err != nil {
			continue
		}
		if errCode, errMsg, hasErr := ParseStreamSSEErrorFrame(frame.Error); hasErr {
			partial := &ChatResult{
				Content: fullText.String(),
				Model:   lastModel,
				Usage:   usage,
			}
			PopulateChatResultFromHeaders(partial, hdr)
			return partial, fmt.Errorf("gateway stream error (%s): %s", errCode, errMsg)
		}
		if frame.Model != "" {
			lastModel = frame.Model
		}
		if frame.Usage != nil {
			usage = *frame.Usage
		}
		if err := applyStreamChunkDeltas(&frame, &fullText, onDelta); err != nil {
			return nil, err
		}
	}

	res := &ChatResult{
		Content: fullText.String(),
		Model:   lastModel,
		Usage:   usage,
	}
	PopulateChatResultFromHeaders(res, hdr)
	return res, scanner.Err()
}

func applyStreamChunkDeltas(frame *streamChunkFrame, fullText *strings.Builder, onDelta func(delta string) error) error {
	for _, ch := range frame.Choices {
		if ch.Delta.Content == "" {
			continue
		}
		fullText.WriteString(ch.Delta.Content)
		if onDelta != nil {
			if err := onDelta(ch.Delta.Content); err != nil {
				return err
			}
		}
	}
	return nil
}

func nextSSEDataPayload(rawLine string) (payload string, ok bool, done bool) {
	line := strings.TrimSpace(rawLine)
	rest, hasPrefix := strings.CutPrefix(line, "data:")
	if !hasPrefix {
		return "", false, false
	}
	payload = strings.TrimSpace(rest)
	if payload == "[DONE]" {
		return "", false, true
	}
	return payload, true, false
}

// StreamResponse executes a streaming OpenAI Responses API call via `POST /v1/responses` (`stream: true`).
func (c *Client) StreamResponse(ctx context.Context, req ResponseRequest, onDelta func(delta string) error) (*ResponseOutput, error) {
	req.Stream = true
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal response stream request: %w", err)
	}
	rawFinal, fullText, err := c.streamResponsesSSE(ctx, bodyBytes, onDelta)
	if err != nil {
		return nil, err
	}
	finalResp := &ResponseOutput{
		Object: "response",
		Status: "completed",
		Model:  req.Model,
	}
	if len(rawFinal) > 0 {
		if err := json.Unmarshal(rawFinal, finalResp); err != nil {
			return nil, fmt.Errorf("decode final response payload: %w", err)
		}
	}
	if len(finalResp.Output) == 0 && fullText != "" {
		finalResp.Output = []ResponseOutputItem{
			{
				Type:   "message",
				Status: "completed",
				Role:   "assistant",
				Content: []ResponseContentPart{
					{Type: "output_text", Text: fullText},
				},
			},
		}
	}
	return finalResp, nil
}

type responseSSEEvent struct {
	Type     string          `json:"type"`
	Delta    string          `json:"delta"`
	Response json.RawMessage `json:"response"`
	Error    *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
}

func (c *Client) streamResponsesSSE(ctx context.Context, bodyBytes []byte, onDelta func(delta string) error) (json.RawMessage, string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/responses", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := ReadErrorBody(resp.Body)
		return nil, "", fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return readResponsesSSEBody(resp.Body, onDelta)
}

func readResponsesSSEBody(body io.Reader, onDelta func(delta string) error) (json.RawMessage, string, error) {
	var fullText strings.Builder
	var rawFinal json.RawMessage

	scanner := bufio.NewScanner(body)
	bufPtr := getClientScannerBuf()
	defer putClientScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], 2*1024*1024)
	for scanner.Scan() {
		payload, ok, done := nextSSEDataPayload(scanner.Text())
		if done {
			break
		}
		if !ok {
			continue
		}
		var ev responseSSEEvent
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			continue
		}
		if ev.Error != nil && ev.Error.Message != "" {
			return nil, "", fmt.Errorf("gateway stream error (%s): %s", ev.Error.Code, ev.Error.Message)
		}
		if ev.Delta != "" {
			fullText.WriteString(ev.Delta)
			if onDelta != nil {
				if err := onDelta(ev.Delta); err != nil {
					return nil, "", err
				}
			}
		}
		if len(ev.Response) > 0 && string(ev.Response) != "null" {
			rawFinal = ev.Response
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	return rawFinal, fullText.String(), nil
}

// ParseStreamSSEErrorFrame decodes an inline SSE `"error"` payload into code and message.
func ParseStreamSSEErrorFrame(raw json.RawMessage) (code string, msg string, ok bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", false
	}
	code = "stream_error"
	msg = string(trimmed)
	var errObj struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	}
	if unmarshalErr := json.Unmarshal(trimmed, &errObj); unmarshalErr == nil && (errObj.Message != "" || errObj.Code != "" || errObj.Type != "") {
		if errObj.Code != "" {
			code = errObj.Code
		} else if errObj.Type != "" {
			code = errObj.Type
		}
		if errObj.Message != "" {
			msg = errObj.Message
		}
	}
	return code, msg, true
}

// PopulateChatResultFromHeaders unpacks GoRoute `X-Gateway-*` telemetry headers onto res.
func PopulateChatResultFromHeaders(res *ChatResult, hdr http.Header) {
	if res == nil || hdr == nil {
		return
	}
	applyIdentityAndCacheHeaders(res, hdr)
	applyGuardrailAndRoutingHeaders(res, hdr)
	applyCostAndDeploymentHeaders(res, hdr)
}

func applyIdentityAndCacheHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Provider")); v != "" {
		res.Provider = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Model")); v != "" {
		res.Model = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Request-Id")); v != "" {
		res.RequestID = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache")); v != "" {
		res.CacheStatus = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache-Type")); v != "" {
		res.CacheType = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache-Similarity")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 && f <= 1.0 {
			res.CacheSimilarity = f
		}
	}
}

func applyGuardrailAndRoutingHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Guardrail-Action")); v != "" {
		res.GuardrailAction = v
		if strings.EqualFold(v, "redact") {
			res.GuardrailRedacted = true
		}
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Output-Redacted")), "true") {
		res.GuardrailRedacted = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Pricing-Status")); v != "" {
		res.PricingStatus = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Route-Reason")); v != "" {
		res.RouteReason = v
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Fallback-Attempted")), "true") {
		res.FallbackAttempted = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Tier-Stepdowns")); v != "" {
		res.TierStepdowns = parseHeaderNonNegInt(v)
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Stream-Continued")), "true") {
		res.StreamContinued = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Fallback-Reason")); v != "" {
		res.FallbackReason = v
	} else if (res.FallbackAttempted || res.TierStepdowns > 0) && res.RouteReason != "" {
		res.FallbackReason = res.RouteReason
	}
}

func applyCostAndDeploymentHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cost-Micros")); v != "" {
		res.CostMicros = parseHeaderInt64(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Routing-Micros")); v != "" {
		res.RoutingMicros = parseHeaderInt64(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Retry-Count")); v != "" {
		res.RetryCount = parseHeaderNonNegInt(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Dropped-Params")); v != "" {
		res.DroppedParams = parseDroppedParamsHeader(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Deployment-Id")); v != "" {
		res.WinningDeployment = v
	} else if res.WinningDeployment == "" {
		res.WinningDeployment = deriveWinningDeployment(res.Provider, res.Model)
	}
}

func parseDroppedParamsHeader(raw string) []string {
	var dropped []string
	for part := range strings.SplitSeq(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			dropped = append(dropped, p)
		}
	}
	return dropped
}

func deriveWinningDeployment(provider, model string) string {
	switch {
	case model != "" && strings.Contains(model, "/"):
		return model
	case provider != "" && model != "":
		return provider + "/" + model
	case model != "":
		return model
	default:
		return provider
	}
}

func parseHeaderInt64(v string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}

func parseHeaderNonNegInt(v string) int {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 || n > math.MaxInt32 {
		return 0
	}
	return int(n)
}
