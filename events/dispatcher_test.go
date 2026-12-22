package events

import (
	"context"
	"testing"
	"time"
)

type slowOrFastResolver struct{}

func (r *slowOrFastResolver) ResolveClientIDs(ctx context.Context, ev Event) ([]string, error) {
	if ev.Type == "slow" {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return []string{"slow-client"}, nil
		}
	}
	return []string{"fast-client"}, nil
}

func TestDispatcher_NoHeadOfLineBlockingAndResolveTimeout(t *testing.T) {
	bus := NewEventBus()
	sm := NewStreamManager()
	fastConn := sm.Connect(ClientSession{ClientID: "fast-client"})
	defer sm.Disconnect(fastConn.ID)

	d := NewDispatcher(bus, sm, &slowOrFastResolver{},
		WithDispatcherWorkers(4),
		WithResolveTimeout(80*time.Millisecond),
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	defer d.Stop()

	bus.Publish(Event{Type: "slow"})
	bus.Publish(Event{Type: "fast"})

	select {
	case <-fastConn.Channel:
		// Delivered promptly without waiting for the slow event.
	case <-time.After(300 * time.Millisecond):
		t.Fatal("fast event was head-of-line blocked by slow event resolution")
	}
}

func TestStreamManager_GlobalMaxTotalConnsEvictsOldest(t *testing.T) {
	sm := NewStreamManager(WithMaxTotalConns(2))

	c1 := sm.Connect(ClientSession{ClientID: "client-1"})
	c2 := sm.Connect(ClientSession{ClientID: "client-2"})
	c3 := sm.Connect(ClientSession{ClientID: "client-3"})
	defer sm.Disconnect(c2.ID)
	defer sm.Disconnect(c3.ID)

	// c1 should have been closed and evicted when c3 connected
	select {
	case _, ok := <-c1.Channel:
		if ok {
			t.Fatal("expected evicted connection c1 channel to be closed")
		}
	default:
		t.Fatal("expected evicted connection c1 channel to be closed immediately")
	}
}
