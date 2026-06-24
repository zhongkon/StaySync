package admin

import "time"

// AuditLog is one entry in the audit trail.
type AuditLog struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"` // username or room ID
	Detail string    `json:"detail"`
	IP     string    `json:"ip"`
	OK     bool      `json:"ok"`
}

// AuditQuery filters for querying the audit log.
type AuditQuery struct {
	Limit  int
	Offset int
	Actor  string
	Action string
}

// AuditStore persists audit log entries.
type AuditStore interface {
	Log(entry AuditLog) error
	// Query returns matching entries (newest first) and the total count before pagination.
	Query(q AuditQuery) (entries []AuditLog, total int, err error)
}
