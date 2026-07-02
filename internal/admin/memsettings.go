package admin

import "sync"

// MemSettingsStore is an in-memory SettingsStore used when PostgreSQL is not configured.
type MemSettingsStore struct {
	mu          sync.RWMutex
	ibsg        *IBSGSettings
	licenseKey  string
}

func NewMemSettingsStore() *MemSettingsStore { return &MemSettingsStore{} }

func (s *MemSettingsStore) LoadIBSG() (IBSGSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ibsg == nil {
		return IBSGSettings{}, ErrSettingsNotFound
	}
	return *s.ibsg, nil
}

func (s *MemSettingsStore) SaveIBSG(cfg IBSGSettings) error {
	s.mu.Lock()
	cp := cfg
	s.ibsg = &cp
	s.mu.Unlock()
	return nil
}

func (s *MemSettingsStore) LoadLicense() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.licenseKey == "" {
		return "", ErrSettingsNotFound
	}
	return s.licenseKey, nil
}

func (s *MemSettingsStore) SaveLicense(key string) error {
	s.mu.Lock()
	s.licenseKey = key
	s.mu.Unlock()
	return nil
}
