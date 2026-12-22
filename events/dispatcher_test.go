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

func TestStreamManager_GlobalMaxTotalConnsFailsClosed(t *testing.T) {
	sm := NewStreamManager(WithMaxTotalConns(2))

	c1 := sm.Connect(ClientSession{ClientID: "client-1"})
	c2 := sm.Connect(ClientSession{ClientID: "client-2"})
	c3 := sm.Connect(ClientSession{ClientID: "client-3"})
	defer sm.Disconnect(c1.ID)
	defer sm.Disconnect(c2.ID)

	if c1 == nil || c2 == nil {
		t.Fatal("expected first two connections to succeed")
	}
	if c3 != nil {
		t.Fatal("expected 3rd connection to fail closed (nil) when global cap is reached")
	}
	// Existing client-1 connection must remain open and reachable
	sm.BroadcastToClient("client-1", []byte("hello"))
	select {
	case msg := <-c1.Channel:
		if string(msg) != "hello" {
			t.Fatalf("unexpected message: %q", msg)
		}
	default:
		t.Fatal("expected client-1 to remain connected and receive broadcasts")
	}
}

func TestDispatcher_StopCancelsInFlightResolversPromptly(t *testing.T) {
	bus := NewEventBus()
	sm := NewStreamManager()
	d := NewDispatcher(bus, sm, &slowOrFastResolver{},
		WithDispatcherWorkers(2),
		WithResolveTimeout(5*time.Second),
	)
	d.Start(context.Background())

	bus.Publish(Event{Type: "slow"})
	time.Sleep(20 * time.Millisecond)

	start := time.Now()
	d.Stop()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected Stop() to cancel in-flight resolvers promptly, took %v", elapsed)
	}
}

func TestFormatSSEDataFrame_PreventsMultilineInjection(t *testing.T) {
	got := formatSSEDataFrame([]byte("line1\nevent: evil\r\nid: 99\rline4"))
	want := "data: line1\ndata: event: evil\ndata: id: 99\ndata: line4\n\n"
	if got != want {
		t.Fatalf("unexpected SSE frame:\ngot:  %q\nwant: %q", got, want)
	}
}
