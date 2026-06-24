package admin

import (
	"errors"
	"time"
)

const (
	RoleIT = "it" // IT — full access incl. user management
	RoleFO = "fo" // Front Office — rooms only
)

// User is one admin portal account.
type User struct {
	Username  string
	Role      string
	Active    bool
	LastLogin *time.Time // nil = never logged in
	CreatedAt time.Time
}

var (
	ErrUserNotFound = errors.New("user not found")
	ErrUserExists   = errors.New("user already exists")
	ErrUserDisabled = errors.New("user account is disabled")
)

// UserStore is implemented by MemUserStore (dev) and PGUserStore (production).
type UserStore interface {
	GetUser(username string) (*User, error)
	// CheckPassword verifies credentials and returns the user on success.
	// Returns ErrUserNotFound on bad credentials and ErrUserDisabled for inactive accounts.
	CheckPassword(username, password string) (*User, error)
	ListUsers() ([]*User, error)
	CreateUser(username, password, role string) error
	UpdatePassword(username, password string) error
	UpdateRole(username, role string) error
	// SetActive enables or disables the account without deleting it.
	SetActive(username string, active bool) error
	// TouchLastLogin records the current time as the user's last login.
	TouchLastLogin(username string) error
	DeleteUser(username string) error
}
