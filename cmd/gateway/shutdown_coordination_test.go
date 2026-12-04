package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestWaitForGatewayTerminationError(t *testing.T) {
	errCh := make(chan error, 1)
	sigCh := make(chan os.Signal, 1)
	wantErr := errors.New("listener failed")
	errCh <- wantErr

	gotErr, gotSig := waitForGatewayTermination(sigCh, errCh)
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("expected runtime error %v, got %v", wantErr, gotErr)
	}
	if gotSig != nil {
		t.Fatalf("expected nil signal, got %v", gotSig)
	}
}

func TestWaitForGatewayTerminationSignal(t *testing.T) {
	errCh := make(chan error, 1)
	sigCh := make(chan os.Signal, 1)
	sigCh <- syscall.SIGTERM

	gotErr, gotSig := waitForGatewayTermination(sigCh, errCh)
	if gotErr != nil {
		t.Fatalf("expected nil error, got %v", gotErr)
	}
	if gotSig != syscall.SIGTERM {
		t.Fatalf("expected SIGTERM, got %v", gotSig)
	}
}
