package poller

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/visioncyberport/staysync/internal/gateway"
	"github.com/visioncyberport/staysync/internal/rezlynx"
	"github.com/visioncyberport/staysync/internal/state"
)

type Poller struct {
	Client     *rezlynx.Client
	Adapter    gateway.Adapter
	Store      *state.Store
	Interval   time.Duration
	CursorFile string
	Logger     *log.Logger

	session string
}

func (p *Poller) Run(ctx context.Context) error {
	cursor, err := p.loadCursor()
	if err != nil {
		return err
	}

	if cursor == 0 {
		// First run: learn the current last TransID (-1 returns the last record)
		// so we only react to NEW movements instead of replaying all history.
		if err := p.ensureSession(ctx); err != nil {
			return err
		}
		items, err := p.Client.GetMovements(ctx, p.session, -1)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.TransID > cursor {
				cursor = it.TransID
			}
		}
		p.saveCursor(cursor)
		p.Logger.Printf("primed cursor at TransID=%d", cursor)
		// TODO (initial state sync): call pmsbkg_BookingSearch for today's
		// ArrivalDate to seed guests already in-house, so existing stays get
		// internet immediately on a fresh deploy.
	}

	ticker := time.NewTicker(p.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			p.logout(context.Background())
			return ctx.Err()
		case <-ticker.C:
			if err := p.tick(ctx, &cursor); err != nil {
				p.Logger.Printf("poll error: %v", err)
				p.session = "" // force re-login on next tick
			}
		}
	}
}

func (p *Poller) tick(ctx context.Context, cursor *int64) error {
	if err := p.ensureSession(ctx); err != nil {
		return err
	}
	items, err := p.Client.GetMovements(ctx, p.session, *cursor)
	if err != nil {
		return err
	}
	for _, it := range items {
		p.handle(ctx, it)
		if it.TransID > *cursor {
			*cursor = it.TransID
		}
	}
	if len(items) > 0 {
		p.saveCursor(*cursor)
	}
	return nil
}

func (p *Poller) handle(ctx context.Context, it rezlynx.MovementItem) {
	g := state.Guest{
		RoomID:   it.RoomID,
		BookRef:  it.BookRef,
		Forename: it.Forename,
		Surname:  it.Surname,
	}

	switch it.EntryType {
	case rezlynx.EntryRoomCheckIn, rezlynx.EntryGuestCheckIn,
		rezlynx.EntryRoomAllocated, rezlynx.EntryGuestAdded,
		rezlynx.EntryCheckOutReversed:
		if g.RoomID == "" {
			return
		}
		p.Store.Set(g)
		if err := p.Adapter.Authorize(ctx, g); err != nil {
			p.Logger.Printf("authorize room=%s: %v", g.RoomID, err)
		}

	case rezlynx.EntryRoomCheckOut, rezlynx.EntryGuestCheckOut,
		rezlynx.EntryRoomUnallocated, rezlynx.EntryGuestRemoved:
		if g.RoomID == "" {
			return
		}
		p.Store.Delete(g.RoomID)
		if err := p.Adapter.Revoke(ctx, g.RoomID); err != nil {
			p.Logger.Printf("revoke room=%s: %v", g.RoomID, err)
		}

	case rezlynx.EntryRoomMove:
		// Revoke the old room, authorize the new one.
		if it.OldRoomID != "" {
			p.Store.Delete(it.OldRoomID)
			if err := p.Adapter.Revoke(ctx, it.OldRoomID); err != nil {
				p.Logger.Printf("revoke (move) room=%s: %v", it.OldRoomID, err)
			}
		}
		if g.RoomID != "" {
			p.Store.Set(g)
			if err := p.Adapter.Authorize(ctx, g); err != nil {
				p.Logger.Printf("authorize (move) room=%s: %v", g.RoomID, err)
			}
		}

	default:
		// 40 alarm, 70 posting-mode, 100/110 detail changes, 120 unlinked,
		// 130 movie access — not relevant to internet authorization.
	}
}

func (p *Poller) ensureSession(ctx context.Context) error {
	if p.session != "" {
		return nil
	}
	sid, err := p.Client.LogIn(ctx)
	if err != nil {
		return err
	}
	p.session = sid
	p.Logger.Printf("Rezlynx session acquired")
	return nil
}

func (p *Poller) logout(ctx context.Context) {
	if p.session == "" {
		return
	}
	if err := p.Client.LogOut(ctx, p.session); err != nil {
		p.Logger.Printf("logout: %v", err)
	}
	p.session = ""
}

func (p *Poller) loadCursor() (int64, error) {
	b, err := os.ReadFile(p.CursorFile)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, nil
	}
	return v, nil
}

func (p *Poller) saveCursor(v int64) {
	if err := os.WriteFile(p.CursorFile, []byte(strconv.FormatInt(v, 10)), 0o644); err != nil {
		p.Logger.Printf("save cursor: %v", err)
	}
}
