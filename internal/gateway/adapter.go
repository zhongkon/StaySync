package gateway

import (
	"context"
	"log"

	"github.com/visioncyberport/staysync/internal/state"
)

// Adapter is implemented once per internet gateway vendor (IBSG, MikroTik,
// Aruba, Ruijie, ...). The poller calls these as PMS movements arrive.
//
// How Authorize/Revoke map onto the real device depends entirely on what the
// IBSG box exposes:
//   - FIAS-style socket/serial  -> emit Guest Check-In / Check-Out records
//   - HTTP / REST API            -> POST authorize/deauthorize for the room
//   - RADIUS / CoA               -> push an Access-Accept (or Disconnect/CoA)
//   - room+name captive portal   -> Authorize is a no-op; portal validates
//                                    against state.Store at login time instead
type Adapter interface {
	Authorize(ctx context.Context, g state.Guest) error
	Revoke(ctx context.Context, roomID string) error
}

// LogAdapter just logs intended actions. Use it to validate the Rezlynx polling
// pipeline end-to-end before the real IBSG adapter exists.
type LogAdapter struct {
	Logger *log.Logger
}

func (a LogAdapter) Authorize(_ context.Context, g state.Guest) error {
	a.Logger.Printf("AUTHORIZE room=%s book=%s guest=%q %q",
		g.RoomID, g.BookRef, g.Forename, g.Surname)
	return nil
}

func (a LogAdapter) Revoke(_ context.Context, roomID string) error {
	a.Logger.Printf("REVOKE   room=%s", roomID)
	return nil
}
