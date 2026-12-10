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
