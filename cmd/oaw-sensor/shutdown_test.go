package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestRequestedStopIsCleanShutdown(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if err := shutdownError(stopped, fmt.Errorf("capture: %w", context.Canceled)); err != nil {
		t.Fatalf("requested stop reported as failure: %v", err)
	}
	if err := shutdownError(context.Background(), context.Canceled); err == nil {
		t.Fatal("cancellation without a requested stop was hidden")
	}
	failure := errors.New("capture device lost")
	if err := shutdownError(stopped, failure); !errors.Is(err, failure) {
		t.Fatalf("unrelated failure during stop was hidden: %v", err)
	}
}

func TestRequestedStopKeepsFailureJoinedWithCancellation(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	failure := errors.New("persist aggregated evidence")
	for name, err := range map[string]error{
		"joined":        errors.Join(context.Canceled, failure),
		"joined-order":  errors.Join(failure, fmt.Errorf("capture: %w", context.Canceled)),
		"multi-wrap":    fmt.Errorf("stop: %w; flush: %w", context.Canceled, failure),
		"nested-joined": fmt.Errorf("run: %w", errors.Join(context.Canceled, failure)),
	} {
		if got := shutdownError(stopped, err); !errors.Is(got, failure) {
			t.Errorf("%s: failure joined with cancellation was hidden: %v", name, got)
		}
	}
	for name, err := range map[string]error{
		"joined-cancellations": errors.Join(context.Canceled, fmt.Errorf("capture: %w", context.Canceled)),
		"nested-cancellation":  fmt.Errorf("run: %w", errors.Join(context.Canceled)),
	} {
		if got := shutdownError(stopped, err); got != nil {
			t.Errorf("%s: requested stop reported as failure: %v", name, got)
		}
	}
}
