package main

import (
	"errors"
	"os"
	"testing"
)

func TestAuditM17UnexpectedServeFailure(t *testing.T) {
	signals := make(chan os.Signal, 1)
	errCh := make(chan error, 1)
	injected := errors.New("injected gRPC serve failure")
	errCh <- injected
	err, sig := waitForGatewayTermination(signals, errCh)
	if !errors.Is(err, injected) || sig != nil {
		t.Fatalf("unexpected runtime result: err=%v signal=%v", err, sig)
	}
}
