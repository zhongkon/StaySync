package gateway

import (
	"context"
	"log"

	"github.com/visioncyberport/staysync/internal/state"
)

// Adapter is implemented once per internet gateway vendor (IBSG, MikroTik,
// Aruba, Ruijie, ...). The poller calls these as PMS movements arrive.
type Adapter interface {
	Authorize(ctx context.Context, g state.Guest) error
	Revoke(ctx context.Context, roomID string) error
	// SetPassword updates the password for an existing room account without
	// revoking the session (used by the admin UI to apply a name change).
	SetPassword(ctx context.Context, roomID, password string) error
}

// LogAdapter just logs intended actions. Use it to validate the Rezlynx polling
// pipeline end-to-end before the real IBSG adapter exists.
type LogAdapter struct {
	Logger *log.Logger
}

func (a LogAdapter) Authorize(_ context.Context, g state.Guest) error {
	a.Logger.Printf("AUTHORIZE room=%s book=%s guest=%q %q depart=%s",
		g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate)
	return nil
}

func (a LogAdapter) Revoke(_ context.Context, roomID string) error {
	a.Logger.Printf("REVOKE   room=%s", roomID)
	return nil
}

func (a LogAdapter) SetPassword(_ context.Context, roomID, _ string) error {
	a.Logger.Printf("SET_PASS room=%s", roomID)
	return nil
}
