package admin

import (
	"sync"
	"time"
)

const maxMemAuditEntries = 1000

// MemAuditStore is an in-memory AuditStore that keeps the last 1000 entries.
type MemAuditStore struct {
	mu      sync.Mutex
	entries []AuditLog
	nextID  int64
}

func NewMemAuditStore() *MemAuditStore { return &MemAuditStore{} }

func (s *MemAuditStore) Log(e AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	e.ID = s.nextID
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	s.entries = append([]AuditLog{e}, s.entries...) // newest first
	if len(s.entries) > maxMemAuditEntries {
		s.entries = s.entries[:maxMemAuditEntries]
	}
	return nil
}

func (s *MemAuditStore) Query(q AuditQuery) ([]AuditLog, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var filtered []AuditLog
	for _, e := range s.entries {
		if q.Actor != "" && e.Actor != q.Actor {
			continue
		}
		if q.Action != "" && e.Action != q.Action {
			continue
		}
		filtered = append(filtered, e)
	}
	total := len(filtered)
	if q.Offset > 0 {
		if q.Offset >= len(filtered) {
			return nil, total, nil
		}
		filtered = filtered[q.Offset:]
	}
	if q.Limit > 0 && len(filtered) > q.Limit {
		filtered = filtered[:q.Limit]
	}
	return filtered, total, nil
}
