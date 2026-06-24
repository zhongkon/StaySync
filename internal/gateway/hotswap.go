package gateway

import (
	"context"
	"sync"

	"github.com/visioncyberport/staysync/internal/state"
)

// HotSwap is a thread-safe Adapter wrapper that allows live reconfiguration
// (e.g. changing iBSG settings from the admin UI) without restarting the service.
type HotSwap struct {
	mu      sync.RWMutex
	current Adapter
}

func NewHotSwap(initial Adapter) *HotSwap {
	return &HotSwap{current: initial}
}

// Swap atomically replaces the underlying adapter. Safe to call at any time.
func (h *HotSwap) Swap(a Adapter) {
	h.mu.Lock()
	h.current = a
	h.mu.Unlock()
}

func (h *HotSwap) Authorize(ctx context.Context, g state.Guest) error {
	h.mu.RLock()
	a := h.current
	h.mu.RUnlock()
	return a.Authorize(ctx, g)
}

func (h *HotSwap) Revoke(ctx context.Context, roomID string) error {
	h.mu.RLock()
	a := h.current
	h.mu.RUnlock()
	return a.Revoke(ctx, roomID)
}

func (h *HotSwap) SetPassword(ctx context.Context, roomID, password string) error {
	h.mu.RLock()
	a := h.current
	h.mu.RUnlock()
	return a.SetPassword(ctx, roomID, password)
}

// Ping delegates to the underlying adapter's Ping method if it has one.
// Used at startup to verify iBSG reachability.
func (h *HotSwap) Ping(ctx context.Context) error {
	h.mu.RLock()
	a := h.current
	h.mu.RUnlock()
	type pinger interface{ Ping(context.Context) error }
	if p, ok := a.(pinger); ok {
		return p.Ping(ctx)
	}
	return nil // LogAdapter has no Ping; treat as OK
}
