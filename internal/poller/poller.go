package poller

import (
	"context"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/visioncyberport/staysync/internal/admin"
	"github.com/visioncyberport/staysync/internal/gateway"
	"github.com/visioncyberport/staysync/internal/rezlynx"
	"github.com/visioncyberport/staysync/internal/state"
)

const loginBackoff = 2 * time.Minute // wait between login retries to avoid account lockout

type Poller struct {
	Client            *rezlynx.Client
	Adapter           gateway.Adapter
	Store             state.Store
	Cursor            CursorStore
	Registry          *admin.Registry // may be nil in tests / dry-run without admin UI
	Interval          time.Duration
	ReconcileInterval time.Duration   // 0 = disabled
	ReconcileNow      chan struct{}    // send to trigger an immediate reconcile; must be buffered(1)
	Logger            *log.Logger

	// Atomic metrics — incremented by the poll loop; read by the license reporter.
	CheckinsTotal  int64 // atomic
	CheckoutsTotal int64 // atomic
	MovementsTotal int64 // atomic
	ReconcileRuns  int64 // atomic

	session string
}

// TriggerReconcile requests an immediate reconcile without waiting for the timer.
// Returns false if a reconcile is already pending (channel full).
func (p *Poller) TriggerReconcile() bool {
	if p.ReconcileNow == nil {
		return false
	}
	select {
	case p.ReconcileNow <- struct{}{}:
		return true
	default:
		return false // already queued
	}
}

func (p *Poller) Run(ctx context.Context) error {
	cursor, err := p.Cursor.Load(ctx)
	if err != nil {
		return err
	}

	// Restore registry from the local state store first — no PMS call needed.
	// This succeeds even if PMS is temporarily unreachable at startup.
	if err := p.seedInHouse(ctx); err != nil {
		p.Logger.Printf("WARNING: registry seed failed (continuing): %v", err)
	}

	if err := p.ensureSession(ctx); err != nil {
		return err
	}

	if cursor == 0 {
		// First run: prime cursor to current position so we don't replay history.
		items, err := p.Client.GetMovements(ctx, p.session, -1)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.TransID > cursor {
				cursor = it.TransID
			}
		}
		if err := p.Cursor.Save(ctx, cursor); err != nil {
			p.Logger.Printf("save cursor: %v", err)
		}
		p.Logger.Printf("primed cursor at TransID=%d", cursor)
	}

	ticker := time.NewTicker(p.Interval)
	defer ticker.Stop()

	// Reconcile ticker fires on a separate (slower) cadence; nil channel = disabled.
	var reconcileCh <-chan time.Time
	if p.ReconcileInterval > 0 {
		rt := time.NewTicker(p.ReconcileInterval)
		defer rt.Stop()
		reconcileCh = rt.C
		p.Logger.Printf("reconciliation enabled every %s", p.ReconcileInterval)
	}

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
		case <-reconcileCh:
			if err := p.reconcile(ctx); err != nil {
				p.Logger.Printf("reconcile error: %v", err)
				p.session = ""
			}
		case <-p.ReconcileNow:
			p.Logger.Printf("reconcile: manual trigger")
			if err := p.reconcile(ctx); err != nil {
				p.Logger.Printf("reconcile (manual) error: %v", err)
				p.session = ""
			}
		}
	}
}

// seedInHouse populates the in-memory registry from the persistent state store.
// Called on every startup because the registry starts empty after each restart.
// Uses the local state store (no PMS call needed) — StaySync maintains staysync_rooms
// through every movement, so it is always the authoritative source of in-house guests.
func (p *Poller) seedInHouse(ctx context.Context) error {
	snapshot := p.Store.Snapshot()
	p.Logger.Printf("seedInHouse: %d guest(s) in local store", len(snapshot))
	for _, g := range snapshot {
		p.Logger.Printf("seedInHouse: room=%s book=%s guest=%q %q depart=%s",
			g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate)
		if p.Registry != nil {
			p.Registry.AddGuest(g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate, false)
		}
		if err := p.Adapter.Authorize(ctx, g); err != nil {
			p.Logger.Printf("seed authorize room=%s: %v", g.RoomID, err)
		}
	}
	p.Logger.Printf("seedInHouse: registry seeded with %d guest(s)", len(snapshot))
	return nil
}

// reconcile compares PMS in-house guests (via BookingSearch) against the local store
// and fixes any drift: authorizes guests that PMS has but StaySync missed, and revokes
// rooms that PMS no longer considers in-house.
func (p *Poller) reconcile(ctx context.Context) error {
	if err := p.ensureSession(ctx); err != nil {
		return err
	}

	pmsItems, err := p.Client.BookingSearch(ctx, p.session)
	if err != nil {
		return fmt.Errorf("BookingSearch: %w", err)
	}

	// Build PMS room map — all guests per room; first entry is the lead (Contact).
	pmsRooms := make(map[string][]rezlynx.BookingItem, len(pmsItems))
	for _, it := range pmsItems {
		if it.RoomID == "" {
			continue
		}
		pmsRooms[it.RoomID] = append(pmsRooms[it.RoomID], it)
	}

	// Build local room map from the persistent state store.
	localSnap := p.Store.Snapshot()
	localRooms := make(map[string]state.Guest, len(localSnap))
	for _, g := range localSnap {
		localRooms[g.RoomID] = g
	}

	// Safety guard: if PMS returned 0 rooms but we have local guests, something is wrong
	// (e.g. empty hotel is extremely unlikely). Skip removals to avoid mass-revoking on error.
	if len(pmsRooms) == 0 && len(localRooms) > 0 {
		p.Logger.Printf("reconcile SKIP — PMS returned 0 rooms but local has %d; skipping removals", len(localRooms))
		return nil
	}

	added, removed := 0, 0

	// PMS has a guest that StaySync missed → authorize.
	for roomID, pmList := range pmsRooms {
		if _, ok := localRooms[roomID]; ok {
			continue
		}
		pm0 := pmList[0]
		g := state.Guest{
			RoomID:     roomID,
			BookRef:    pm0.BookRef,
			Forename:   pm0.Forename,
			Surname:    pm0.Surname,
			DepartDate: pm0.DepartureDate,
		}
		p.Logger.Printf("reconcile ADD room=%s book=%s %d guest(s) lead=%q %q depart=%s",
			roomID, pm0.BookRef, len(pmList), pm0.Forename, pm0.Surname, pm0.DepartureDate)
		if p.Registry != nil {
			p.Registry.AddGuest(g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate, false)
			for _, pm := range pmList[1:] {
				p.Registry.AddGuest(g.RoomID, "", pm.Forename, pm.Surname, "", false)
			}
		}
		p.Store.Set(g)
		if err := p.Adapter.Authorize(ctx, g); err != nil {
			p.Logger.Printf("reconcile authorize room=%s: %v", roomID, err)
		}
		added++
	}

	// StaySync has a room that PMS no longer considers in-house → revoke.
	for roomID, lg := range localRooms {
		if _, ok := pmsRooms[roomID]; ok {
			continue // still in PMS, keep it
		}
		p.Logger.Printf("reconcile REMOVE room=%s book=%s guest=%q %q (not in PMS)",
			roomID, lg.BookRef, lg.Forename, lg.Surname)
		if p.Registry != nil {
			p.Registry.RemoveRoom(roomID)
		}
		p.Store.Delete(roomID)
		if err := p.Adapter.Revoke(ctx, roomID); err != nil {
			p.Logger.Printf("reconcile revoke room=%s: %v", roomID, err)
		}
		removed++
	}

	p.Logger.Printf("reconcile done — pms=%d local=%d added=%d removed=%d",
		len(pmsRooms), len(localRooms), added, removed)
	atomic.AddInt64(&p.ReconcileRuns, 1)
	return nil
}

func (p *Poller) tick(ctx context.Context, cursor *int64) error {
	if err := p.ensureSession(ctx); err != nil {
		return err
	}
	items, err := p.Client.GetMovements(ctx, p.session, *cursor)
	if err != nil {
		return err
	}
	if len(items) > 0 {
		p.Logger.Printf("poll: %d new movement(s) since TransID=%d", len(items), *cursor)
	}
	for _, it := range items {
		p.Logger.Printf("movement TransID=%d EntryType=%d room=%s book=%s guest=%q %q",
			it.TransID, it.EntryType, it.RoomID, it.BookRef, it.Forename, it.Surname)
		p.handle(ctx, it)
		atomic.AddInt64(&p.MovementsTotal, 1)
		if it.TransID > *cursor {
			*cursor = it.TransID
		}
	}
	if len(items) > 0 {
		if err := p.Cursor.Save(ctx, *cursor); err != nil {
			p.Logger.Printf("save cursor: %v", err)
		}
	}
	return nil
}

func (p *Poller) handle(ctx context.Context, it rezlynx.MovementItem) {
	g := state.Guest{
		RoomID:     it.RoomID,
		BookRef:    it.BookRef,
		Forename:   it.Forename,
		Surname:    it.Surname,
		DepartDate: it.DepartureDate,
	}

	switch it.EntryType {
	case rezlynx.EntryRoomCheckIn, rezlynx.EntryGuestCheckIn,
		rezlynx.EntryRoomAllocated, rezlynx.EntryGuestAdded,
		rezlynx.EntryCheckOutReversed:
		if g.RoomID == "" {
			return
		}
		// EntryRoomCheckIn / EntryRoomAllocated signal a fresh booking — clear previous guests.
		resetRoom := it.EntryType == rezlynx.EntryRoomCheckIn || it.EntryType == rezlynx.EntryRoomAllocated
		if p.Registry != nil {
			p.Registry.AddGuest(g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate, resetRoom)
		}
		p.Store.Set(g)
		atomic.AddInt64(&p.CheckinsTotal, 1)
		if err := p.Adapter.Authorize(ctx, g); err != nil {
			p.Logger.Printf("authorize room=%s: %v", g.RoomID, err)
		}

	case rezlynx.EntryRoomCheckOut, rezlynx.EntryGuestCheckOut,
		rezlynx.EntryRoomUnallocated, rezlynx.EntryGuestRemoved:
		if g.RoomID == "" {
			return
		}
		if p.Registry != nil {
			p.Registry.RemoveRoom(g.RoomID)
		}
		p.Store.Delete(g.RoomID)
		atomic.AddInt64(&p.CheckoutsTotal, 1)
		if err := p.Adapter.Revoke(ctx, g.RoomID); err != nil {
			p.Logger.Printf("revoke room=%s: %v", g.RoomID, err)
		}

	case rezlynx.EntryRoomMove:
		if it.OldRoomID != "" {
			if p.Registry != nil {
				p.Registry.MoveRoom(it.OldRoomID, g.RoomID)
			}
			p.Store.Delete(it.OldRoomID)
			if err := p.Adapter.Revoke(ctx, it.OldRoomID); err != nil {
				p.Logger.Printf("revoke (move) room=%s: %v", it.OldRoomID, err)
			}
		}
		if g.RoomID != "" {
			if p.Registry != nil {
				p.Registry.AddGuest(g.RoomID, g.BookRef, g.Forename, g.Surname, g.DepartDate, false)
			}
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
		p.Logger.Printf("Rezlynx login failed: %v — retrying in %s", err, loginBackoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(loginBackoff):
		}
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
