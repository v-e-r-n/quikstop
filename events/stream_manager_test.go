package events

import (
	"sync"
	"testing"
)

func TestStreamManager_ConcurrentBroadcastAndDisconnect_NoPanic(t *testing.T) {
	sm := NewStreamManager()

	const iterations = 200
	for i := 0; i < iterations; i++ {
		conn := sm.Connect(ClientSession{ClientID: "client-1"})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sm.BroadcastToClient("client-1", []byte("ping"))
			}
		}()
		go func() {
			defer wg.Done()
			sm.Disconnect(conn.ID)
		}()
		wg.Wait()
	}
}

func TestStreamManager_PerClientCapEvictsOldest(t *testing.T) {
	sm := NewStreamManager(WithMaxConnsPerClient(2))

	c1 := sm.Connect(ClientSession{ClientID: "u1"})
	c2 := sm.Connect(ClientSession{ClientID: "u1"})
	c3 := sm.Connect(ClientSession{ClientID: "u1"})

	// c1 should have been closed and evicted
	if _, open := <-c1.Channel; open {
		t.Fatal("expected oldest connection c1 to be closed when per-client cap exceeded")
	}
	sm.mu.RLock()
	count := len(sm.clientConnections["u1"])
	indexCount := len(sm.connIndex)
	sm.mu.RUnlock()
	if count != 2 || indexCount != 2 {
		t.Fatalf("expected 2 active connections for u1, got conns=%d index=%d", count, indexCount)
	}

	sm.Disconnect(c2.ID)
	sm.Disconnect(c3.ID)
	sm.mu.RLock()
	remaining := len(sm.connIndex)
	sm.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining connections, got %d", remaining)
	}
}

func TestEventBus_OnDropOutsideLock_NoDeadlock(t *testing.T) {
	var bus *EventBus
	var ch chan Event
	unsubscribed := false
	bus = NewEventBus(WithOnDrop(func(ev Event) {
		if !unsubscribed {
			unsubscribed = true
			bus.Unsubscribe(ch) // Would deadlock if Publish held RLock across onDrop
		}
	}))

	ch = bus.Subscribe()
	// Fill subscriber buffer (capacity 100) + 1 to trigger onDrop
	for i := 0; i < 101; i++ {
		bus.Publish(NewEvent(EventType("test"), EventPayload{}, EventMeta{}))
	}
	if !unsubscribed {
		t.Fatal("expected onDrop callback to execute and unsubscribe without deadlocking")
	}
}
