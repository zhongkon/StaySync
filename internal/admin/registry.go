package admin

import (
	"sort"
	"sync"
)

// GuestInfo is one guest's name as received from the PMS movement feed.
type GuestInfo struct {
	Forename string
	Surname  string
}

// RoomEntry tracks every PMS guest for a room and which one the staff selected.
type RoomEntry struct {
	RoomID           string
	BookRef          string
	DepartDate       string
	Guests           []GuestInfo
	SelectedIdx      int    // index into Guests; 0 = first (default)
	PasswordOverride string // if non-empty, used instead of selected guest's surname
}

// Password returns the effective iBSG password: override if set, otherwise the selected guest's surname.
func (e *RoomEntry) Password() string {
	if e.PasswordOverride != "" {
		return e.PasswordOverride
	}
	if len(e.Guests) == 0 {
		return ""
	}
	idx := e.SelectedIdx
	if idx < 0 || idx >= len(e.Guests) {
		idx = 0
	}
	return e.Guests[idx].Surname
}

// Registry is a thread-safe map of roomID → RoomEntry.
// The poller updates it as PMS movements arrive; the admin HTTP server reads it.
type Registry struct {
	mu    sync.RWMutex
	rooms map[string]*RoomEntry
}

func NewRegistry() *Registry {
	return &Registry{rooms: make(map[string]*RoomEntry)}
}

// AddGuest adds (or deduplicates) a guest for a room.
// resetRoom=true clears any previous guests (new booking / fresh check-in).
func (r *Registry) AddGuest(roomID, bookRef, forename, surname, departDate string, resetRoom bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, exists := r.rooms[roomID]
	if !exists || resetRoom {
		entry = &RoomEntry{
			RoomID:      roomID,
			BookRef:     bookRef,
			DepartDate:  departDate,
			SelectedIdx: 0,
			// PasswordOverride intentionally cleared on new booking / reset
		}
		r.rooms[roomID] = entry
	}

	for _, g := range entry.Guests {
		if g.Forename == forename && g.Surname == surname {
			return // already tracked
		}
	}
	entry.Guests = append(entry.Guests, GuestInfo{Forename: forename, Surname: surname})
	if bookRef != "" {
		entry.BookRef = bookRef
	}
	if departDate != "" {
		entry.DepartDate = departDate
	}
}

// RemoveRoom clears a room on checkout.
func (r *Registry) RemoveRoom(roomID string) {
	r.mu.Lock()
	delete(r.rooms, roomID)
	r.mu.Unlock()
}

// MoveRoom carries the guest list and override from oldRoomID to newRoomID.
func (r *Registry) MoveRoom(oldRoomID, newRoomID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.rooms[oldRoomID]; ok {
		entry.RoomID = newRoomID
		r.rooms[newRoomID] = entry
		delete(r.rooms, oldRoomID)
	}
}

// Rooms returns a sorted snapshot of all room entries.
func (r *Registry) Rooms() []RoomEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RoomEntry, 0, len(r.rooms))
	for _, e := range r.rooms {
		out = append(out, copyEntry(e))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RoomID < out[j].RoomID })
	return out
}

// SetSelected clears any override and updates the selected guest index; returns a snapshot.
func (r *Registry) SetSelected(roomID string, idx int) (*RoomEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.rooms[roomID]
	if !ok || idx < 0 || idx >= len(entry.Guests) {
		return nil, false
	}
	entry.SelectedIdx = idx
	entry.PasswordOverride = "" // selecting a guest clears any manual override
	cp := copyEntry(entry)
	return &cp, true
}

// SetPasswordOverride sets (or clears when empty) a manual password for a room.
func (r *Registry) SetPasswordOverride(roomID, override string) (*RoomEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.rooms[roomID]
	if !ok {
		return nil, false
	}
	entry.PasswordOverride = override
	cp := copyEntry(entry)
	return &cp, true
}

// ClearOverride removes any manual password override (used by reset).
func (r *Registry) ClearOverride(roomID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.rooms[roomID]; ok {
		e.PasswordOverride = ""
	}
}

// Get returns a snapshot of one room entry.
func (r *Registry) Get(roomID string) (*RoomEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.rooms[roomID]
	if !ok {
		return nil, false
	}
	cp := copyEntry(e)
	return &cp, true
}

func copyEntry(e *RoomEntry) RoomEntry {
	return RoomEntry{
		RoomID:           e.RoomID,
		BookRef:          e.BookRef,
		DepartDate:       e.DepartDate,
		SelectedIdx:      e.SelectedIdx,
		PasswordOverride: e.PasswordOverride,
		Guests:           append([]GuestInfo(nil), e.Guests...),
	}
}
