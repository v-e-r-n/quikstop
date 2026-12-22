package events

import (
	"sync"

	"github.com/google/uuid"
)

const (
	defaultMaxConnsPerClient = 16
	defaultMaxTotalConns     = 10_000
)

// StreamManagerOption configures a StreamManager.
type StreamManagerOption func(*StreamManager)

// WithMaxConnsPerClient sets the maximum concurrent SSE connections allowed per client ID.
// When exceeded, the oldest connection for that client is closed and evicted.
// Defaults to 16.
func WithMaxConnsPerClient(max int) StreamManagerOption {
	return func(sm *StreamManager) {
		if max > 0 {
			sm.maxConnsPerClient = max
		}
	}
}

// WithMaxTotalConns sets the global maximum concurrent SSE connections across all clients.
// When exceeded, new connections fail closed (Connect returns nil; NewSSEHandler returns 503).
// Defaults to 10,000.
func WithMaxTotalConns(max int) StreamManagerOption {
	return func(sm *StreamManager) {
		if max > 0 {
			sm.maxTotalConns = max
		}
	}
}

// StreamManager manages client connections and broadcasting.
type StreamManager struct {
	mu                sync.RWMutex
	clientConnections map[string]map[string]*Connection // clientID -> connID -> Connection
	connIndex         map[string]string                 // connID -> clientID (O(1) Disconnect)
	nextSeq           uint64
	maxConnsPerClient int
	maxTotalConns     int
}

// NewStreamManager creates a new StreamManager.
func NewStreamManager(opts ...StreamManagerOption) *StreamManager {
	sm := &StreamManager{
		clientConnections: make(map[string]map[string]*Connection),
		connIndex:         make(map[string]string),
		maxConnsPerClient: defaultMaxConnsPerClient,
		maxTotalConns:     defaultMaxTotalConns,
	}
	for _, opt := range opts {
		opt(sm)
	}
	return sm
}

// Connect registers a new client session connection.
// Returns nil if the global maxTotalConns limit has been reached (fail-closed).
func (sm *StreamManager) Connect(session ClientSession) *Connection {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	conns := sm.clientConnections[session.ClientID]
	willEvictOwn := sm.maxConnsPerClient > 0 && len(conns) >= sm.maxConnsPerClient

	// Fail closed when global connection cap is reached and this connect would increase total count.
	if !willEvictOwn && sm.maxTotalConns > 0 && len(sm.connIndex) >= sm.maxTotalConns {
		return nil
	}

	sm.nextSeq++
	conn := &Connection{
		ID:      uuid.New().String(),
		Session: session,
		Channel: make(chan []byte, 64),
		seq:     sm.nextSeq,
	}

	if conns == nil {
		conns = make(map[string]*Connection)
		sm.clientConnections[session.ClientID] = conns
	}

	// Enforce per-client connection cap by closing and evicting this client's oldest connection.
	if willEvictOwn {
		var oldest *Connection
		for _, c := range conns {
			if oldest == nil || c.seq < oldest.seq {
				oldest = c
			}
		}
		if oldest != nil {
			sm.closeConn(oldest)
			delete(conns, oldest.ID)
			delete(sm.connIndex, oldest.ID)
		}
	}

	conns[conn.ID] = conn
	sm.connIndex[conn.ID] = session.ClientID

	return conn
}

// Disconnect removes a specific connection by its ID in O(1) time.
func (sm *StreamManager) Disconnect(connID string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	clientID, ok := sm.connIndex[connID]
	if !ok {
		return
	}
	delete(sm.connIndex, connID)

	if conns, ok := sm.clientConnections[clientID]; ok {
		if conn, ok := conns[connID]; ok {
			sm.closeConn(conn)
			delete(conns, connID)
		}
		if len(conns) == 0 {
			delete(sm.clientConnections, clientID)
		}
	}
}

// DisconnectAllForClient disconnects all active connections for a given client ID.
func (sm *StreamManager) DisconnectAllForClient(clientID string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if conns, ok := sm.clientConnections[clientID]; ok {
		for connID, conn := range conns {
			sm.closeConn(conn)
			delete(sm.connIndex, connID)
		}
		delete(sm.clientConnections, clientID)
	}
}

// BroadcastToClient sends data to all active connections for a given client ID.
func (sm *StreamManager) BroadcastToClient(clientID string, data []byte) {
	sm.mu.RLock()
	conns, ok := sm.clientConnections[clientID]
	if !ok {
		sm.mu.RUnlock()
		return
	}

	// Copy pointers under RLock to prevent blocking other writes
	connsCopy := make([]*Connection, 0, len(conns))
	for _, conn := range conns {
		connsCopy = append(connsCopy, conn)
	}
	sm.mu.RUnlock()

	for _, conn := range connsCopy {
		sm.sendToConn(conn, data)
	}
}

// sendToConn attempts to send data to a connection's channel in a non-blocking way.
// Holding conn.mu.RLock across the non-blocking select prevents a send-on-closed-channel
// panic when closeConn concurrently acquires conn.mu.Lock to close conn.Channel.
func (sm *StreamManager) sendToConn(conn *Connection, data []byte) {
	conn.mu.RLock()
	defer conn.mu.RUnlock()

	if conn.closed {
		return
	}

	select {
	case conn.Channel <- data:
	default:
		// Drop data if connection buffer is full to prevent slowing down dispatcher
	}
}

// closeConn safely closes a connection's channel.
func (sm *StreamManager) closeConn(conn *Connection) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.closed {
		close(conn.Channel)
		conn.closed = true
	}
}
