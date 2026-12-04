package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func waitForCoalesceWaiters(t *testing.T, repo *PostgresRepository, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		repo.lookupMu.Lock()
		call := repo.lookupCalls[key]
		current := 0
		if call != nil {
			current = call.waiters
		}
		repo.lookupMu.Unlock()
		if current == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("coalesced lookup %q did not reach %d waiters", key, want)
}

func TestCoalesceLookupCancelsWorkWhenLastWaiterLeaves(t *testing.T) {
	repo := &PostgresRepository{}

	started := make(chan struct{})
	workCanceled := make(chan struct{})
	var startOnce sync.Once
	var cancelOnce sync.Once
	fn := func(ctx context.Context) (any, error) {
		startOnce.Do(func() { close(started) })
		<-ctx.Done()
		cancelOnce.Do(func() { close(workCanceled) })
		return nil, ctx.Err()
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, err := repo.coalesceLookup(leaderCtx, "lookup", fn)
		leaderErr <- err
	}()
	<-started

	followerOneCtx, cancelFollowerOne := context.WithCancel(context.Background())
	defer cancelFollowerOne()
	followerOneErr := make(chan error, 1)
	go func() {
		_, err := repo.coalesceLookup(followerOneCtx, "lookup", fn)
		followerOneErr <- err
	}()

	followerTwoCtx, cancelFollowerTwo := context.WithCancel(context.Background())
	defer cancelFollowerTwo()
	followerTwoErr := make(chan error, 1)
	go func() {
		_, err := repo.coalesceLookup(followerTwoCtx, "lookup", fn)
		followerTwoErr <- err
	}()

	waitForCoalesceWaiters(t, repo, "lookup", 3)

	cancelFollowerOne()
	select {
	case err := <-followerOneErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("first follower error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first follower did not return after cancellation")
	}
	select {
	case <-workCanceled:
		t.Fatal("underlying lookup was canceled while two waiters remained")
	case <-time.After(75 * time.Millisecond):
	}

	cancelFollowerTwo()
	cancelLeader()
	for name, errCh := range map[string]chan error{
		"second follower": followerTwoErr,
		"leader":          leaderErr,
	} {
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s error = %v, want context.Canceled", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not return after cancellation", name)
		}
	}

	select {
	case <-workCanceled:
	case <-time.After(50 * time.Millisecond):
		t.Fatal("underlying lookup context was not canceled within 50ms of the last waiter leaving")
	}
}

func TestCoalesceLookupSharesResultWhileWaitersRemain(t *testing.T) {
	repo := &PostgresRepository{}
	release := make(chan struct{})
	started := make(chan struct{})
	var startOnce sync.Once
	fn := func(context.Context) (any, error) {
		startOnce.Do(func() { close(started) })
		<-release
		return "shared", nil
	}

	leaderErr := make(chan error, 1)
	go func() {
		_, err := repo.coalesceLookup(context.Background(), "shared", fn)
		leaderErr <- err
	}()
	<-started

	followerCtx, cancelFollower := context.WithCancel(context.Background())
	followerValue := make(chan any, 1)
	followerErr := make(chan error, 1)
	go func() {
		value, err := repo.coalesceLookup(followerCtx, "shared", fn)
		followerValue <- value
		followerErr <- err
	}()
	waitForCoalesceWaiters(t, repo, "shared", 2)

	cancelFollower()
	if err := <-followerErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("follower error = %v, want context.Canceled", err)
	}

	close(release)
	if err := <-leaderErr; err != nil {
		t.Fatalf("leader error = %v", err)
	}
	select {
	case value := <-followerValue:
		if value != nil {
			t.Fatalf("canceled follower value = %v, want nil", value)
		}
	default:
	}
}
