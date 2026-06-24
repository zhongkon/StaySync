package admin

import (
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type memUser struct {
	User
	hash []byte
}

// MemUserStore is an in-memory UserStore used when PostgreSQL is not configured.
type MemUserStore struct {
	mu    sync.RWMutex
	users map[string]*memUser
}

func NewMemUserStore() *MemUserStore {
	return &MemUserStore{users: make(map[string]*memUser)}
}

func (s *MemUserStore) GetUser(username string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return nil, ErrUserNotFound
	}
	cp := u.User
	return &cp, nil
}

func (s *MemUserStore) CheckPassword(username, password string) (*User, error) {
	s.mu.RLock()
	u, ok := s.users[username]
	s.mu.RUnlock()
	if !ok {
		// constant-time dummy compare to prevent timing attacks
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$invalidhashpadding000000000000000000000000000000000000"), []byte(password))
		return nil, ErrUserNotFound
	}
	if err := bcrypt.CompareHashAndPassword(u.hash, []byte(password)); err != nil {
		return nil, ErrUserNotFound
	}
	if !u.Active {
		return nil, ErrUserDisabled
	}
	cp := u.User
	return &cp, nil
}

func (s *MemUserStore) ListUsers() ([]*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		cp := u.User
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (s *MemUserStore) CreateUser(username, password, role string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[username]; ok {
		return ErrUserExists
	}
	now := time.Now().UTC()
	s.users[username] = &memUser{
		User: User{Username: username, Role: role, Active: true, CreatedAt: now},
		hash: hash,
	}
	return nil
}

func (s *MemUserStore) UpdatePassword(username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrUserNotFound
	}
	u.hash = hash
	return nil
}

func (s *MemUserStore) UpdateRole(username, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrUserNotFound
	}
	u.Role = role
	return nil
}

func (s *MemUserStore) SetActive(username string, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrUserNotFound
	}
	u.Active = active
	return nil
}

func (s *MemUserStore) TouchLastLogin(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return ErrUserNotFound
	}
	now := time.Now().UTC()
	u.LastLogin = &now
	return nil
}

func (s *MemUserStore) DeleteUser(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[username]; !ok {
		return ErrUserNotFound
	}
	delete(s.users, username)
	return nil
}
