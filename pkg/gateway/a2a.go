package gateway

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"google.golang.org/protobuf/types/known/structpb"
)

// A2APart represents a single content unit inside an A2AMessage or A2AArtifact.
// Populate exactly one of Text, URL, Raw, or Data.
type A2APart struct {
	Text      string         `json:"text,omitempty"`
	URL       string         `json:"url,omitempty"`
	Raw       []byte         `json:"raw,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	Filename  string         `json:"filename,omitempty"`
	MediaType string         `json:"media_type,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// A2AMessage represents a structured A2A v1.0 message exchanged with an upstream agent.
type A2AMessage struct {
	MessageID        string         `json:"message_id,omitempty"`
	ContextID        string         `json:"context_id,omitempty"`
	TaskID           string         `json:"task_id,omitempty"`
	Role             string         `json:"role,omitempty"` // "user" or "agent"
	Parts            []A2APart      `json:"parts,omitempty"`
	ReferenceTaskIDs []string       `json:"reference_task_ids,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// A2ATaskStatus captures the current lifecycle state and optional status message of an A2ATask.
type A2ATaskStatus struct {
	State     string      `json:"state,omitempty"`
	Message   *A2AMessage `json:"message,omitempty"`
	Timestamp *time.Time  `json:"timestamp,omitempty"`
}

// A2AArtifact represents an output artifact produced by an A2A agent task.
type A2AArtifact struct {
	ArtifactID  string         `json:"artifact_id,omitempty"`
	Name        string         `json:"name,omitempty"`
	Description string         `json:"description,omitempty"`
	Parts       []A2APart      `json:"parts,omitempty"`
	Extensions  []string       `json:"extensions,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// A2ATask represents the persisted state, artifacts, and conversation history of an A2A v1.0 task.
type A2ATask struct {
	ID        string         `json:"id"`
	ContextID string         `json:"context_id,omitempty"`
	Status    *A2ATaskStatus `json:"status,omitempty"`
	Artifacts []A2AArtifact  `json:"artifacts,omitempty"`
	History   []A2AMessage   `json:"history,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// A2AMessageRequest configures an A2A v1.0 SendMessage call via `POST /a2a/v1/agents/{slug}`.
type A2AMessageRequest struct {
	Message  *A2AMessage    `json:"message,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// A2AMessageResponse holds the task or direct message returned by an A2A v1.0 SendMessage call.
type A2AMessageResponse struct {
	Task    *A2ATask    `json:"task,omitempty"`
	Message *A2AMessage `json:"message,omitempty"`
}

// SendA2AMessage sends a message to an A2A agent via `POST /a2a/v1/agents/{agentSlug}`.
func (c *Client) SendA2AMessage(ctx context.Context, agentSlug string, req A2AMessageRequest) (*A2AMessageResponse, error) {
	pbReq, err := toProtoSendMessageRequest(req)
	if err != nil {
		return nil, fmt.Errorf("encode a2a message request: %w", err)
	}
	reqJSON, err := a2a.ProtoJSONMarshaler.Marshal(pbReq)
	if err != nil {
		return nil, fmt.Errorf("marshal a2a message request: %w", err)
	}

	endpointURL := fmt.Sprintf("%s/a2a/v1/agents/%s", c.baseURL, url.PathEscape(agentSlug))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(reqJSON))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("a2a error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var sendResp pb.SendMessageResponse
	if err := a2a.StrictProtoJSONUnmarshaler.Unmarshal(respBody, &sendResp); err != nil {
		return nil, fmt.Errorf("unmarshal a2a response: %w (body: %s)", err, string(respBody))
	}
	return fromProtoSendMessageResponse(&sendResp), nil
}

// GetA2ATask retrieves an A2A task by ID via `GET /a2a/v1/agents/{agentSlug}/tasks/{taskID}`.
func (c *Client) GetA2ATask(ctx context.Context, agentSlug, taskID string) (*A2ATask, error) {
	endpointURL := fmt.Sprintf("%s/a2a/v1/agents/%s/tasks/%s", c.baseURL, url.PathEscape(agentSlug), url.PathEscape(taskID))
	return c.doA2ATaskRequest(ctx, http.MethodGet, endpointURL)
}

// CancelA2ATask cancels an active A2A task via `POST /a2a/v1/agents/{agentSlug}/tasks/{taskID}:cancel`.
func (c *Client) CancelA2ATask(ctx context.Context, agentSlug, taskID string) (*A2ATask, error) {
	endpointURL := fmt.Sprintf("%s/a2a/v1/agents/%s/tasks/%s:cancel", c.baseURL, url.PathEscape(agentSlug), url.PathEscape(taskID))
	return c.doA2ATaskRequest(ctx, http.MethodPost, endpointURL)
}

func (c *Client) doA2ATaskRequest(ctx context.Context, method, endpointURL string) (*A2ATask, error) {
	httpReq, err := http.NewRequestWithContext(ctx, method, endpointURL, nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("a2a error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var task pb.Task
	if err := a2a.StrictProtoJSONUnmarshaler.Unmarshal(respBody, &task); err != nil {
		return nil, fmt.Errorf("unmarshal a2a task: %w (body: %s)", err, string(respBody))
	}
	return fromProtoTask(&task), nil
}

func toProtoRole(role string) pb.Role {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "agent", "assistant", "role_agent":
		return pb.Role_ROLE_AGENT
	case "user", "role_user", "":
		return pb.Role_ROLE_USER
	default:
		return pb.Role_ROLE_USER
	}
}

func fromProtoRole(role pb.Role) string {
	switch role {
	case pb.Role_ROLE_AGENT:
		return "agent"
	case pb.Role_ROLE_USER:
		return "user"
	default:
		return ""
	}
}

func toProtoStruct(m map[string]any) (*structpb.Struct, error) {
	if len(m) == 0 {
		return nil, nil
	}
	return structpb.NewStruct(m)
}

func fromProtoStruct(s *structpb.Struct) map[string]any {
	if s == nil {
		return nil
	}
	return s.AsMap()
}

func toProtoPart(part A2APart) (*pb.Part, error) {
	out := &pb.Part{
		Filename:  part.Filename,
		MediaType: part.MediaType,
	}
	if len(part.Metadata) > 0 {
		st, err := toProtoStruct(part.Metadata)
		if err != nil {
			return nil, err
		}
		out.Metadata = st
	}
	switch {
	case len(part.Data) > 0:
		st, err := structpb.NewValue(part.Data)
		if err != nil {
			return nil, err
		}
		out.Content = &pb.Part_Data{Data: st}
	case len(part.Raw) > 0:
		out.Content = &pb.Part_Raw{Raw: slices.Clone(part.Raw)}
	case part.URL != "":
		out.Content = &pb.Part_Url{Url: part.URL}
	default:
		out.Content = &pb.Part_Text{Text: part.Text}
	}
	return out, nil
}

func fromProtoPart(part *pb.Part) A2APart {
	if part == nil {
		return A2APart{}
	}
	out := A2APart{
		Filename:  part.Filename,
		MediaType: part.MediaType,
		Metadata:  fromProtoStruct(part.Metadata),
	}
	switch c := part.Content.(type) {
	case *pb.Part_Text:
		out.Text = c.Text
	case *pb.Part_Url:
		out.URL = c.Url
	case *pb.Part_Raw:
		out.Raw = slices.Clone(c.Raw)
	case *pb.Part_Data:
		if c.Data != nil {
			if m, ok := c.Data.AsInterface().(map[string]any); ok {
				out.Data = m
			}
		}
	}
	return out
}

func toProtoSendMessageRequest(req A2AMessageRequest) (*pb.SendMessageRequest, error) {
	out := &pb.SendMessageRequest{}
	if len(req.Metadata) > 0 {
		st, err := toProtoStruct(req.Metadata)
		if err != nil {
			return nil, err
		}
		out.Metadata = st
	}
	if req.Message != nil {
		msg := &pb.Message{
			MessageId:        req.Message.MessageID,
			ContextId:        req.Message.ContextID,
			TaskId:           req.Message.TaskID,
			Role:             toProtoRole(req.Message.Role),
			ReferenceTaskIds: slices.Clone(req.Message.ReferenceTaskIDs),
		}
		if len(req.Message.Metadata) > 0 {
			st, err := toProtoStruct(req.Message.Metadata)
			if err != nil {
				return nil, err
			}
			msg.Metadata = st
		}
		for _, p := range req.Message.Parts {
			pp, err := toProtoPart(p)
			if err != nil {
				return nil, err
			}
			msg.Parts = append(msg.Parts, pp)
		}
		out.Message = msg
	}
	return out, nil
}

func fromProtoMessage(msg *pb.Message) *A2AMessage {
	if msg == nil {
		return nil
	}
	out := &A2AMessage{
		MessageID:        msg.MessageId,
		ContextID:        msg.ContextId,
		TaskID:           msg.TaskId,
		Role:             fromProtoRole(msg.Role),
		ReferenceTaskIDs: slices.Clone(msg.ReferenceTaskIds),
		Metadata:         fromProtoStruct(msg.Metadata),
	}
	if len(msg.Parts) > 0 {
		out.Parts = make([]A2APart, 0, len(msg.Parts))
		for _, p := range msg.Parts {
			out.Parts = append(out.Parts, fromProtoPart(p))
		}
	}
	return out
}

func fromProtoTask(task *pb.Task) *A2ATask {
	if task == nil {
		return nil
	}
	out := &A2ATask{
		ID:        task.Id,
		ContextID: task.ContextId,
		Metadata:  fromProtoStruct(task.Metadata),
	}
	if task.Status != nil {
		st := &A2ATaskStatus{
			State:   task.Status.State.String(),
			Message: fromProtoMessage(task.Status.Message),
		}
		if task.Status.Timestamp != nil {
			ts := task.Status.Timestamp.AsTime()
			st.Timestamp = &ts
		}
		out.Status = st
	}
	if len(task.Artifacts) > 0 {
		out.Artifacts = make([]A2AArtifact, 0, len(task.Artifacts))
		for _, art := range task.Artifacts {
			if art == nil {
				continue
			}
			a := A2AArtifact{
				ArtifactID:  art.ArtifactId,
				Name:        art.Name,
				Description: art.Description,
				Extensions:  slices.Clone(art.Extensions),
				Metadata:    fromProtoStruct(art.Metadata),
			}
			for _, p := range art.Parts {
				a.Parts = append(a.Parts, fromProtoPart(p))
			}
			out.Artifacts = append(out.Artifacts, a)
		}
	}
	if len(task.History) > 0 {
		out.History = make([]A2AMessage, 0, len(task.History))
		for _, h := range task.History {
			if m := fromProtoMessage(h); m != nil {
				out.History = append(out.History, *m)
			}
		}
	}
	return out
}

func fromProtoSendMessageResponse(resp *pb.SendMessageResponse) *A2AMessageResponse {
	if resp == nil {
		return nil
	}
	out := &A2AMessageResponse{}
	switch p := resp.Payload.(type) {
	case *pb.SendMessageResponse_Task:
		out.Task = fromProtoTask(p.Task)
	case *pb.SendMessageResponse_Message:
		out.Message = fromProtoMessage(p.Message)
	}
	return out
}
