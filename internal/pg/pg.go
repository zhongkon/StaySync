package pg

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/visioncyberport/staysync/internal/state"
)

// Store is a PostgreSQL-backed implementation of state.Store and poller.CursorStore.
// It auto-migrates the required tables on first connect.
type Store struct {
	db     *sql.DB
	siteID string
	log    *log.Logger
}

func New(ctx context.Context, connURL, siteID string, logger *log.Logger) (*Store, error) {
	db, err := sql.Open("pgx", connURL)
	if err != nil {
		return nil, fmt.Errorf("pg open: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("pg ping: %w", err)
	}
	s := &Store{db: db, siteID: siteID, log: logger}
	if err := s.migrate(ctx); err != nil {
		return nil, fmt.Errorf("pg migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB returns the underlying *sql.DB so other packages can share the connection pool.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS staysync_cursor (
			site_id  TEXT PRIMARY KEY,
			trans_id BIGINT NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS staysync_rooms (
			site_id     TEXT    NOT NULL,
			room_id     TEXT    NOT NULL,
			book_ref    TEXT    NOT NULL DEFAULT '',
			forename    TEXT    NOT NULL DEFAULT '',
			surname     TEXT    NOT NULL DEFAULT '',
			depart_date TEXT    NOT NULL DEFAULT '',
			PRIMARY KEY (site_id, room_id)
		);
	`)
	return err
}

// --- CursorStore ---

func (s *Store) Load(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx,
		`SELECT trans_id FROM staysync_cursor WHERE site_id = $1`, s.siteID,
	).Scan(&v)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return v, err
}

func (s *Store) Save(ctx context.Context, v int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO staysync_cursor (site_id, trans_id)
		VALUES ($1, $2)
		ON CONFLICT (site_id) DO UPDATE SET trans_id = EXCLUDED.trans_id
	`, s.siteID, v)
	return err
}

// --- state.Store ---

func (s *Store) Set(g state.Guest) {
	_, err := s.db.ExecContext(context.Background(), `
		INSERT INTO staysync_rooms (site_id, room_id, book_ref, forename, surname, depart_date)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (site_id, room_id) DO UPDATE SET
			book_ref    = EXCLUDED.book_ref,
			forename    = EXCLUDED.forename,
			surname     = EXCLUDED.surname,
			depart_date = EXCLUDED.depart_date
	`, s.siteID, g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate)
	if err != nil {
		s.log.Printf("pg set room=%s: %v", g.RoomID, err)
	}
}

func (s *Store) Delete(roomID string) {
	_, err := s.db.ExecContext(context.Background(),
		`DELETE FROM staysync_rooms WHERE site_id = $1 AND room_id = $2`,
		s.siteID, roomID,
	)
	if err != nil {
		s.log.Printf("pg delete room=%s: %v", roomID, err)
	}
}

func (s *Store) Get(roomID string) (state.Guest, bool) {
	var g state.Guest
	err := s.db.QueryRowContext(context.Background(), `
		SELECT room_id, book_ref, forename, surname, depart_date
		FROM staysync_rooms WHERE site_id = $1 AND room_id = $2
	`, s.siteID, roomID).Scan(&g.RoomID, &g.BookRef, &g.Forename, &g.Surname, &g.DepartDate)
	if err != nil {
		return state.Guest{}, false
	}
	return g, true
}

func (s *Store) Snapshot() map[string]state.Guest {
	rows, err := s.db.QueryContext(context.Background(), `
		SELECT room_id, book_ref, forename, surname, depart_date
		FROM staysync_rooms WHERE site_id = $1
	`, s.siteID)
	if err != nil {
		s.log.Printf("pg snapshot: %v", err)
		return nil
	}
	defer rows.Close()
	out := make(map[string]state.Guest)
	for rows.Next() {
		var g state.Guest
		if err := rows.Scan(&g.RoomID, &g.BookRef, &g.Forename, &g.Surname, &g.DepartDate); err == nil {
			out[g.RoomID] = g
		}
	}
	return out
}
