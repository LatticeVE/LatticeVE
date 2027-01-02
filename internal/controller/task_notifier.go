package controller

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
)

const (
	taskWakeupChannel     = "tasks:wakeup"
	taskWakeupPublishBuf  = 256
	taskWakeupRetryDelay  = time.Second
	taskWakeupPublishWait = time.Second
)

// TaskNotifier fans out task-queued wakeups to long-polling host agents within
// a controller process using a single shared Valkey Pub/Sub subscription and
// publisher goroutine (when Valkey is configured).
type TaskNotifier struct {
	mu      sync.Mutex
	waiters map[string]map[chan struct{}]struct{}

	cache     cache.Store
	pubCh     chan string
	cancel    context.CancelFunc
	closed    chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func NewTaskNotifier(ctx context.Context, store cache.Store) *TaskNotifier {
	if ctx == nil {
		ctx = context.Background()
	}
	n := &TaskNotifier{
		waiters: make(map[string]map[chan struct{}]struct{}),
		cache:   store,
		closed:  make(chan struct{}),
	}
	if store != nil && store.Backend() == "valkey" {
		subCtx, cancel := context.WithCancel(ctx)
		n.cancel = cancel
		n.pubCh = make(chan string, taskWakeupPublishBuf)
		n.wg.Add(2)
		go n.runSubscriber(subCtx)
		go n.runPublisher(subCtx)
	}
	return n
}

func (n *TaskNotifier) runSubscriber(ctx context.Context) {
	defer n.wg.Done()
	for ctx.Err() == nil {
		sub, err := n.cache.Subscribe(ctx, taskWakeupChannel)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(taskWakeupRetryDelay):
			}
			continue
		}
		ch := sub.Channel()
	readLoop:
		for {
			select {
			case <-ctx.Done():
				_ = sub.Close()
				return
			case msg, ok := <-ch:
				if !ok {
					_ = sub.Close()
					break readLoop
				}
				n.wakeLocal(msg)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(taskWakeupRetryDelay):
		}
	}
}

func (n *TaskNotifier) runPublisher(ctx context.Context) {
	defer n.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case target := <-n.pubCh:
			pubCtx, cancel := context.WithTimeout(ctx, taskWakeupPublishWait)
			_ = n.cache.Publish(pubCtx, taskWakeupChannel, target)
			cancel()
		}
	}
}

// Done returns a channel that is closed when Close begins draining waiters.
// Returns nil on a nil receiver.
func (n *TaskNotifier) Done() <-chan struct{} {
	if n == nil {
		return nil
	}
	return n.closed
}

// Close signals waiting long-pollers and stops background Valkey Pub/Sub
// goroutines. Safe on nil receiver.
func (n *TaskNotifier) Close() {
	if n == nil {
		return
	}
	n.closeOnce.Do(func() {
		close(n.closed)
		if n.cancel != nil {
			n.cancel()
		}
		n.wg.Wait()
	})
}

// Register subscribes a single long-poll waiter for hostID.
func (n *TaskNotifier) Register(hostID string) (<-chan struct{}, func()) {
	key := strings.ToLower(strings.TrimSpace(hostID))
	ch := make(chan struct{}, 1)
	if n == nil || key == "" {
		return ch, func() {}
	}
	n.mu.Lock()
	set := n.waiters[key]
	if set == nil {
		set = make(map[chan struct{}]struct{})
		n.waiters[key] = set
	}
	set[ch] = struct{}{}
	n.mu.Unlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			n.mu.Lock()
			if s := n.waiters[key]; s != nil {
				delete(s, ch)
				if len(s) == 0 {
					delete(n.waiters, key)
				}
			}
			n.mu.Unlock()
		})
	}
	return ch, unregister
}

// Notify wakes local long-polling waiters immediately and enqueues a
// non-blocking publish to Valkey when configured.
func (n *TaskNotifier) Notify(hostID string) {
	if n == nil {
		return
	}
	target := strings.ToLower(strings.TrimSpace(hostID))
	if target == "" {
		target = "*"
	}
	n.wakeLocal(target)
	if n.pubCh != nil {
		select {
		case n.pubCh <- target:
		default:
		}
	}
}

func (n *TaskNotifier) wakeLocal(target string) {
	t := strings.ToLower(strings.TrimSpace(target))
	n.mu.Lock()
	defer n.mu.Unlock()
	if t == "" || t == "*" {
		for _, set := range n.waiters {
			for ch := range set {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
		return
	}
	for ch := range n.waiters[t] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
