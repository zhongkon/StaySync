package admin

import "errors"

// IBSGSettings holds the live configuration for the iBSG captive-portal adapter.
type IBSGSettings struct {
	BaseURL    string `json:"baseURL"`    // empty = dry-run / LogAdapter
	Policy     string `json:"policy"`     // iBSG policy name
	Concurrent int    `json:"concurrent"` // max simultaneous devices per room (0 = policy default)
}

// ErrSettingsNotFound is returned when no settings have been saved yet.
var ErrSettingsNotFound = errors.New("settings not found")

// SettingsStore persists settings across restarts.
type SettingsStore interface {
	LoadIBSG() (IBSGSettings, error) // returns ErrSettingsNotFound on first run
	SaveIBSG(IBSGSettings) error

	LoadLicense() (string, error) // returns ErrSettingsNotFound when not yet set
	SaveLicense(key string) error
}
