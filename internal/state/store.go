package state

import "sync"

// Guest is an in-house guest currently occupying a room.
type Guest struct {
	RoomID   string
	BookRef  string
	Forename string
	Surname  string
}

// Store holds the current room -> guest mapping (who is checked in right now).
// Later this is what the captive portal queries for room+surname authentication.
type Store struct {
	mu    sync.RWMutex
	rooms map[string]Guest
}

func NewStore() *Store {
	return &Store{rooms: make(map[string]Guest)}
}

func (s *Store) Set(g Guest) {
	s.mu.Lock()
	s.rooms[g.RoomID] = g
	s.mu.Unlock()
}

func (s *Store) Delete(roomID string) {
	s.mu.Lock()
	delete(s.rooms, roomID)
	s.mu.Unlock()
}

func (s *Store) Get(roomID string) (Guest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.rooms[roomID]
	return g, ok
}

func (s *Store) Snapshot() map[string]Guest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Guest, len(s.rooms))
	for k, v := range s.rooms {
		out[k] = v
	}
	return out
}
