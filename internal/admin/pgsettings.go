package admin

import (
	"context"
	"database/sql"
	"encoding/json"
)

// PGSettingsStore persists settings in the staysync_settings key-value table.
type PGSettingsStore struct {
	db *sql.DB
}

func NewPGSettingsStore(db *sql.DB) (*PGSettingsStore, error) {
	s := &PGSettingsStore{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PGSettingsStore) migrate() error {
	_, err := s.db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS staysync_settings (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
	`)
	return err
}

func (s *PGSettingsStore) LoadIBSG() (IBSGSettings, error) {
	var raw string
	err := s.db.QueryRowContext(context.Background(),
		`SELECT value FROM staysync_settings WHERE key = 'ibsg'`,
	).Scan(&raw)
	if err == sql.ErrNoRows {
		return IBSGSettings{}, ErrSettingsNotFound
	}
	if err != nil {
		return IBSGSettings{}, err
	}
	var cfg IBSGSettings
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return IBSGSettings{}, err
	}
	return cfg, nil
}

func (s *PGSettingsStore) SaveIBSG(cfg IBSGSettings) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(context.Background(), `
		INSERT INTO staysync_settings (key, value) VALUES ('ibsg', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
	`, string(b))
	return err
}

func (s *PGSettingsStore) LoadLicense() (string, error) {
	var raw string
	err := s.db.QueryRowContext(context.Background(),
		`SELECT value FROM staysync_settings WHERE key = 'license_key'`,
	).Scan(&raw)
	if err == sql.ErrNoRows {
		return "", ErrSettingsNotFound
	}
	return raw, err
}

func (s *PGSettingsStore) SaveLicense(key string) error {
	_, err := s.db.ExecContext(context.Background(), `
		INSERT INTO staysync_settings (key, value) VALUES ('license_key', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
	`, key)
	return err
}
