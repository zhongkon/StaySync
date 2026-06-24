package state

import "sync"

// Guest is an in-house guest currently occupying a room.
type Guest struct {
	RoomID     string
	BookRef    string
	Forename   string
	Surname    string
	DepartDate string // YYYY-MM-DD checkout date; used to set iBSG expire
}

// Store is the room→guest state, implemented by MemStore (memory) or pg.Store (PostgreSQL).
type Store interface {
	Set(g Guest)
	Delete(roomID string)
	Get(roomID string) (Guest, bool)
	Snapshot() map[string]Guest
}

// MemStore is the in-memory Store implementation.
type MemStore struct {
	mu    sync.RWMutex
	rooms map[string]Guest
}

func NewMemStore() *MemStore { return &MemStore{rooms: make(map[string]Guest)} }

func (s *MemStore) Set(g Guest) {
	s.mu.Lock()
	s.rooms[g.RoomID] = g
	s.mu.Unlock()
}

func (s *MemStore) Delete(roomID string) {
	s.mu.Lock()
	delete(s.rooms, roomID)
	s.mu.Unlock()
}

func (s *MemStore) Get(roomID string) (Guest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.rooms[roomID]
	return g, ok
}

func (s *MemStore) Snapshot() map[string]Guest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Guest, len(s.rooms))
	for k, v := range s.rooms {
		out[k] = v
	}
	return out
}
