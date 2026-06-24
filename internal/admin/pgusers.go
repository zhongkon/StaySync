package admin

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// PGUserStore is the PostgreSQL-backed UserStore.
type PGUserStore struct {
	db *sql.DB
}

func NewPGUserStore(db *sql.DB) (*PGUserStore, error) {
	s := &PGUserStore{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PGUserStore) migrate() error {
	_, err := s.db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS staysync_admin_users (
			username      TEXT PRIMARY KEY,
			password_hash TEXT NOT NULL,
			role          TEXT NOT NULL DEFAULT 'fo',
			active        BOOLEAN NOT NULL DEFAULT TRUE,
			last_login    TIMESTAMPTZ,
			created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		ALTER TABLE staysync_admin_users ADD COLUMN IF NOT EXISTS active     BOOLEAN    NOT NULL DEFAULT TRUE;
		ALTER TABLE staysync_admin_users ADD COLUMN IF NOT EXISTS last_login  TIMESTAMPTZ;
		ALTER TABLE staysync_admin_users ADD COLUMN IF NOT EXISTS created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW();
	`)
	return err
}

func (s *PGUserStore) GetUser(username string) (*User, error) {
	var u User
	var lastLogin sql.NullTime
	err := s.db.QueryRowContext(context.Background(),
		`SELECT username, role, active, last_login, created_at
		   FROM staysync_admin_users WHERE username = $1`, username,
	).Scan(&u.Username, &u.Role, &u.Active, &lastLogin, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLogin = &t
	}
	return &u, nil
}

func (s *PGUserStore) CheckPassword(username, password string) (*User, error) {
	var u User
	var hash string
	var lastLogin sql.NullTime
	err := s.db.QueryRowContext(context.Background(),
		`SELECT username, role, active, last_login, created_at, password_hash
		   FROM staysync_admin_users WHERE username = $1`, username,
	).Scan(&u.Username, &u.Role, &u.Active, &lastLogin, &u.CreatedAt, &hash)
	if err == sql.ErrNoRows {
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$invalidhashpadding000000000000000000000000000000000000"), []byte(password))
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, ErrUserNotFound
	}
	if !u.Active {
		return nil, ErrUserDisabled
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLogin = &t
	}
	return &u, nil
}

func (s *PGUserStore) ListUsers() ([]*User, error) {
	rows, err := s.db.QueryContext(context.Background(),
		`SELECT username, role, active, last_login, created_at
		   FROM staysync_admin_users ORDER BY username`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		var u User
		var lastLogin sql.NullTime
		if err := rows.Scan(&u.Username, &u.Role, &u.Active, &lastLogin, &u.CreatedAt); err != nil {
			return nil, err
		}
		if lastLogin.Valid {
			t := lastLogin.Time
			u.LastLogin = &t
		}
		out = append(out, &u)
	}
	return out, rows.Err()
}

func (s *PGUserStore) CreateUser(username, password, role string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(context.Background(),
		`INSERT INTO staysync_admin_users (username, password_hash, role, active, created_at)
		 VALUES ($1, $2, $3, TRUE, NOW())`,
		username, string(hash), role,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrUserExists
		}
		return err
	}
	return nil
}

func (s *PGUserStore) UpdatePassword(username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(context.Background(),
		`UPDATE staysync_admin_users SET password_hash = $1 WHERE username = $2`,
		string(hash), username,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PGUserStore) UpdateRole(username, role string) error {
	res, err := s.db.ExecContext(context.Background(),
		`UPDATE staysync_admin_users SET role = $1 WHERE username = $2`, role, username,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PGUserStore) SetActive(username string, active bool) error {
	res, err := s.db.ExecContext(context.Background(),
		`UPDATE staysync_admin_users SET active = $1 WHERE username = $2`, active, username,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PGUserStore) TouchLastLogin(username string) error {
	_, err := s.db.ExecContext(context.Background(),
		`UPDATE staysync_admin_users SET last_login = $1 WHERE username = $2`,
		time.Now().UTC(), username,
	)
	return err
}

func (s *PGUserStore) DeleteUser(username string) error {
	res, err := s.db.ExecContext(context.Background(),
		`DELETE FROM staysync_admin_users WHERE username = $1`, username,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

// isUniqueViolation checks for PostgreSQL unique constraint violation (SQLSTATE 23505).
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "23505")
}
