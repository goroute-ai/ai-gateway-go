package a2a

import (
	"context"
	"strings"
	"testing"
)

func TestDecodeA2AStreamEnvelopeAcceptsVersionedAndLegacy(t *testing.T) {
	versioned := []byte(`{"version":1,"event_id":"evt-1","event_seq":3,"event_type":"status","task_id":"task-1","state":"working","payload":{"state":"working"}}`)
	envelope, legacy, err := DecodeA2AStreamEnvelope(versioned)
	if err != nil {
		t.Fatalf("versioned envelope rejected: %v", err)
	}
	if legacy {
		t.Fatal("versioned envelope reported as legacy")
	}
	if envelope.Version != 1 || envelope.EventID != "evt-1" || envelope.EventSeq != 3 || envelope.TaskID != "task-1" || envelope.State != "working" {
		t.Fatalf("unexpected versioned envelope: %+v", envelope)
	}
	if string(envelope.Payload) != `{"state":"working"}` {
		t.Fatalf("payload = %s", envelope.Payload)
	}

	before := legacyA2AStreamEnvelopeCount()
	legacyPayload := []byte(`{"event_seq":4,"event_type":"status","state":"working","message":"legacy"}`)
	envelope, legacy, err = DecodeA2AStreamEnvelope(legacyPayload)
	if err != nil {
		t.Fatalf("legacy payload rejected: %v", err)
	}
	if !legacy || envelope.EventSeq != 4 || envelope.EventType != "status" || string(envelope.Payload) != string(legacyPayload) {
		t.Fatalf("unexpected legacy envelope: %+v legacy=%v", envelope, legacy)
	}
	recordLegacyStreamEnvelope(context.Background())
	if got := legacyA2AStreamEnvelopeCount(); got != before+1 {
		t.Fatalf("legacy envelope counter = %d, want %d", got, before+1)
	}
}

func TestDecodeA2AStreamEnvelopeRejectsMalformedPayloads(t *testing.T) {
	cases := map[string][]byte{
		"empty":              {},
		"invalid json":       []byte(`{"version":`),
		"unsupported ver":    []byte(`{"version":2,"event_seq":1}`),
		"zero legacy seq":    []byte(`{"event_seq":0,"event_type":"status"}`),
		"missing type":       []byte(`{"event_seq":1}`),
		"v1 missing id":      []byte(`{"version":1,"event_seq":1,"event_type":"status","task_id":"t","payload":{}}`),
		"v1 missing task":    []byte(`{"version":1,"event_id":"e","event_seq":1,"event_type":"status","payload":{}}`),
		"v1 missing payload": []byte(`{"version":1,"event_id":"e","event_seq":1,"event_type":"status","task_id":"t"}`),
	}
	for name, payload := range cases {
		if _, _, err := DecodeA2AStreamEnvelope(payload); err == nil {
			t.Fatalf("%s payload was accepted: %s", name, strings.TrimSpace(string(payload)))
		}
	}
}
