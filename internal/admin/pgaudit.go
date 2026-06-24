package admin

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
)

// PGAuditStore persists the audit log in PostgreSQL.
type PGAuditStore struct {
	db *sql.DB
}

func NewPGAuditStore(db *sql.DB) (*PGAuditStore, error) {
	s := &PGAuditStore{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PGAuditStore) migrate() error {
	_, err := s.db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS staysync_audit_log (
			id      BIGSERIAL PRIMARY KEY,
			ts      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			actor   TEXT NOT NULL DEFAULT '',
			action  TEXT NOT NULL DEFAULT '',
			target  TEXT NOT NULL DEFAULT '',
			detail  TEXT NOT NULL DEFAULT '',
			ip      TEXT NOT NULL DEFAULT '',
			ok      BOOLEAN NOT NULL DEFAULT TRUE
		);
		CREATE INDEX IF NOT EXISTS staysync_audit_log_ts_idx ON staysync_audit_log (ts DESC);
	`)
	return err
}

func (s *PGAuditStore) Log(e AuditLog) error {
	_, err := s.db.ExecContext(context.Background(), `
		INSERT INTO staysync_audit_log (ts, actor, action, target, detail, ip, ok)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, time.Now().UTC(), e.Actor, e.Action, e.Target, e.Detail, e.IP, e.OK)
	return err
}

func (s *PGAuditStore) Query(q AuditQuery) ([]AuditLog, int, error) {
	ctx := context.Background()
	where, args := buildLogWhere(q)

	var total int
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM staysync_audit_log"+where, args...,
	).Scan(&total); err != nil {
		return nil, 0, err
	}

	lim := q.Limit
	if lim <= 0 || lim > 500 {
		lim = 50
	}
	n := len(args)
	args = append(args, lim, q.Offset)
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, ts, actor, action, target, detail, ip, ok FROM staysync_audit_log"+
			where+" ORDER BY ts DESC LIMIT $"+strconv.Itoa(n+1)+" OFFSET $"+strconv.Itoa(n+2),
		args...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []AuditLog
	for rows.Next() {
		var e AuditLog
		if err := rows.Scan(&e.ID, &e.Time, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP, &e.OK); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func buildLogWhere(q AuditQuery) (string, []any) {
	var clauses []string
	var args []any
	if q.Actor != "" {
		args = append(args, q.Actor)
		clauses = append(clauses, "actor = $"+strconv.Itoa(len(args)))
	}
	if q.Action != "" {
		args = append(args, q.Action)
		clauses = append(clauses, "action = $"+strconv.Itoa(len(args)))
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}
