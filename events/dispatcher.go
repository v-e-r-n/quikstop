package events

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/v-e-r-n/quikstop/core"
)

const (
	defaultDispatcherWorkers = 8
	defaultResolveTimeout    = 5 * time.Second
)

// DispatcherOption configures a Dispatcher.
type DispatcherOption func(*Dispatcher)

// WithDispatcherWorkers sets the number of concurrent event dispatch workers (default: 8).
func WithDispatcherWorkers(n int) DispatcherOption {
	return func(d *Dispatcher) {
		if n > 0 {
			d.workers = n
		}
	}
}

// WithResolveTimeout sets the per-event timeout for ResolveClientIDs (default: 5s).
func WithResolveTimeout(timeout time.Duration) DispatcherOption {
	return func(d *Dispatcher) {
		if timeout > 0 {
			d.resolveTimeout = timeout
		}
	}
}

// Dispatcher coordinates event fanning out to resolved active clients.
type Dispatcher struct {
	bus            *EventBus
	sm             *StreamManager
	resolver       RecipientResolver
	workers        int
	resolveTimeout time.Duration
	subCh          chan Event
	stopCh         chan struct{}
	cancelMu       sync.Mutex
	runCancel      context.CancelFunc
	stopped        bool
	wg             sync.WaitGroup
	startOnce      sync.Once
	stopOnce       sync.Once
}

// NewDispatcher creates a new Dispatcher.
func NewDispatcher(bus *EventBus, sm *StreamManager, resolver RecipientResolver, opts ...DispatcherOption) *Dispatcher {
	d := &Dispatcher{
		bus:            bus,
		sm:             sm,
		resolver:       resolver,
		workers:        defaultDispatcherWorkers,
		resolveTimeout: defaultResolveTimeout,
		stopCh:         make(chan struct{}),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Start spawns the bounded event dispatch worker pool. Safe to call only once.
func (d *Dispatcher) Start(ctx context.Context) {
	d.startOnce.Do(func() {
		runCtx, runCancel := context.WithCancel(ctx)
		d.cancelMu.Lock()
		if d.stopped {
			d.cancelMu.Unlock()
			runCancel()
			return
		}
		d.runCancel = runCancel
		d.cancelMu.Unlock()

		d.subCh = d.bus.Subscribe()
		workCh := make(chan Event, d.workers*4)

		var workersWG sync.WaitGroup
		for i := 0; i < d.workers; i++ {
			workersWG.Add(1)
			go func() {
				defer workersWG.Done()
				for ev := range workCh {
					if runCtx.Err() != nil {
						return
					}
					d.dispatchOne(runCtx, ev)
				}
			}()
		}

		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer runCancel()
			defer workersWG.Wait()
			defer close(workCh)
			defer d.bus.Unsubscribe(d.subCh)

			for {
				select {
				case <-d.stopCh:
					return
				case <-runCtx.Done():
					return
				case ev, ok := <-d.subCh:
					if !ok {
						return
					}
					select {
					case workCh <- ev:
					case <-d.stopCh:
						return
					case <-runCtx.Done():
						return
					}
				}
			}
		}()
	})
}

func (d *Dispatcher) dispatchOne(ctx context.Context, ev Event) {
	resolveCtx, cancel := context.WithTimeout(ctx, d.resolveTimeout)
	defer cancel()

	// 1. Resolve targeted clients under per-event timeout so slow lookups cannot HOL-block other events.
	clientIDs, err := d.resolver.ResolveClientIDs(resolveCtx, ev)
	if err != nil {
		core.Logger().Warn("Failed to resolve event recipients",
			"component", "events",
			"error", err,
			"type", ev.Type,
		)
		return
	}

	if len(clientIDs) == 0 {
		return
	}

	// 2. Marshal to JSON once for all recipients
	data, err := json.Marshal(ev)
	if err != nil {
		core.Logger().Error("Failed to marshal event payload",
			"component", "events",
			"error", err,
			"type", ev.Type,
		)
		return
	}

	// 3. Fan out to active connections of resolved clients
	for _, clientID := range clientIDs {
		d.sm.BroadcastToClient(clientID, data)
	}
}

// Stop gracefully shuts down the dispatcher loop, cancelling in-flight resolvers and waiting for workers.
func (d *Dispatcher) Stop() {
	d.stopOnce.Do(func() {
		d.cancelMu.Lock()
		d.stopped = true
		cancel := d.runCancel
		d.cancelMu.Unlock()
		if cancel != nil {
			cancel()
		}
		close(d.stopCh)
		d.wg.Wait()
	})
}
