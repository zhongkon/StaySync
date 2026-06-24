package admin

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

const sessionTTL = 8 * time.Hour

type sessionData struct {
	Username string
	Role     string
	Expires  time.Time
}

// SessionStore holds active login sessions in memory.
// Sessions are lost on restart — users must log in again.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]sessionData
}

func NewSessionStore() *SessionStore {
	s := &SessionStore{sessions: make(map[string]sessionData)}
	go s.cleanupLoop()
	return s
}

// Create makes a new session token for the given user and returns it.
func (s *SessionStore) Create(username, role string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	s.mu.Lock()
	s.sessions[token] = sessionData{
		Username: username,
		Role:     role,
		Expires:  time.Now().Add(sessionTTL),
	}
	s.mu.Unlock()
	return token, nil
}

// Get validates a token and returns the session (sliding 8-hour window).
func (s *SessionStore) Get(token string) (sessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.sessions[token]
	if !ok || time.Now().After(d.Expires) {
		delete(s.sessions, token)
		return sessionData{}, false
	}
	d.Expires = time.Now().Add(sessionTTL)
	s.sessions[token] = d
	return d, true
}

// Delete removes a session (logout).
func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// DeleteByUsername force-logs-out all active sessions belonging to the given user.
// Called when a user account is disabled.
func (s *SessionStore) DeleteByUsername(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for token, d := range s.sessions {
		if d.Username == username {
			delete(s.sessions, token)
		}
	}
}

func (s *SessionStore) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Minute)
	for range ticker.C {
		s.mu.Lock()
		now := time.Now()
		for k, v := range s.sessions {
			if now.After(v.Expires) {
				delete(s.sessions, k)
			}
		}
		s.mu.Unlock()
	}
}
