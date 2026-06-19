# StaySync

Keeps a guest's internet access in sync with their stay. StaySync watches a
Guestline **Rezlynx** PMS for room movements and drives an **iBSG** hotel internet
gateway, so WiFi/internet access follows check-in / check-out automatically.

## Data flow

```
Rezlynx PMS (SOAP)                this service                     IBSG gateway
------------------                ------------                     ------------
LogIn  -> SessionID
pmsfoh_GetMovements(TransID) ---> poller (cursor) ---> state.Store
   (poll every N seconds)              |                  (room -> guest)
                                       v
                                  gateway.Adapter --------> Authorize / Revoke
```

The poller keeps a **TransID cursor** (`cursor.txt`) and asks Rezlynx for every
movement since the last one it processed. Each movement is mapped to an action on
the gateway adapter.

## EntryType -> action mapping

| Code | Meaning                  | Action          |
|------|--------------------------|-----------------|
| 10   | room check-in            | Authorize       |
| 50   | guest check-in           | Authorize       |
| 80   | guest added to room      | Authorize       |
| 160  | room allocated           | Authorize       |
| 140  | check-out reversed       | Authorize       |
| 20   | room check-out           | Revoke          |
| 60   | guest check-out          | Revoke          |
| 90   | guest removed            | Revoke          |
| 150  | room unallocated         | Revoke          |
| 30   | room move                | Revoke old + Authorize new |
| 40/70/100/110/120/130 | misc changes | ignored |

Tune this in `internal/poller/poller.go` once you confirm how your property uses
room-level (10/20) vs guest-level (50/60) movements.

## Run

```bash
cp .env.example .env        # fill REZLYNX_PASSWORD from Guestline's separate email
set -a; source .env; set +a
go run ./cmd/gateway
```

On first start it primes the cursor to "now" (so it won't replay history) and then
logs `AUTHORIZE` / `REVOKE` lines via the placeholder `LogAdapter`. Trigger a
check-in/out in the sandbox front-end PMS and watch them appear.

## Layout

```
cmd/gateway/main.go          wiring, env config, graceful shutdown
internal/rezlynx/            SOAP client (LogIn, LogOut, GetMovements) + types
internal/poller/             movement loop, TransID cursor, EntryType dispatch
internal/state/              in-memory room -> guest map
internal/gateway/            Adapter interface + LogAdapter placeholder
internal/ibsg/               iBSG 3.5 REST adapter (the real gateway driver)
```

## iBSG adapter

`internal/ibsg` drives the iBSG 3.5 REST API:

| Event              | iBSG call                                            |
|--------------------|------------------------------------------------------|
| check-in           | `POST /manager/account/` (create room account)       |
| check-in (exists)  | `PUT /manager/account/` state=true (reactivate)       |
| check-out          | `PUT /manager/account/` state=false + kick sessions   |
| kick session       | `GET /authentication/login/?login=` then `DELETE /authentication/logout/?ip=&mac=` |

Credential scheme: **login = room number, passwd = guest surname** (the room+name
captive-portal pattern). Change this in `internal/ibsg/adapter.go::Authorize` if
your portal collects different fields.

Important: the iBSG API authorises callers by **source-IP allowlist** (a `401`
means the host is not permitted) — add this service's host to the iBSG API access
list. Set `IBSG_BASE_URL` to enable it; leave blank to dry-run with `LogAdapter`.

## Next steps

1. **Initial state sync** — seed in-house guests on startup via
   `pmsbkg_BookingSearch` (today's `ArrivalDate`) so existing stays get internet
   immediately on a fresh deploy.
2. **Checkout date -> expire** — pull the departure date (BookingSearch or
   `pmsprf_GetProfileSummaryV4`) and pass it as iBSG `expire` so accounts also
   auto-expire as a safety net beyond the checkout movement.
3. **Persistence** — move the cursor + state from file/memory to PostgreSQL for
   restart safety and the multi-site model.
4. **Verify response parsing** — confirm the `LogInResult` element name and the
   `MovementItem` fields against live sandbox responses; adjust XML tags if needed.
5. **Confirm credential scheme** — verify your iBSG portal expects room + surname;
   adjust `Authorize` if it uses a PIN or a different login field.
```
