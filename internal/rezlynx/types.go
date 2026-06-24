package rezlynx

// EntryType codes returned by pmsfoh_GetMovements.
// Source: Guestline sample doc (pmsfoh_GetMovements.txt).
const (
	EntryRoomCheckIn       = 10  // room check-in
	EntryRoomCheckOut      = 20  // room check-out
	EntryRoomMove          = 30  // room-move
	EntryAlarmChange       = 40  // wake-up call change
	EntryGuestCheckIn      = 50  // guest check-in
	EntryGuestCheckOut     = 60  // guest check-out
	EntryPostingModeChange = 70  // InterfacePostingMode change
	EntryGuestAdded        = 80  // guest added to room
	EntryGuestRemoved      = 90  // guest removed from room reservation
	EntryGuestDetails      = 100 // change to guest details
	EntryGuestProfile      = 110 // change to guest profile details
	EntryGuestUnlinked     = 120 // guest unlinked
	EntryMovieAccess       = 130 // change to MovieAccess
	EntryCheckOutReversed  = 140 // check-out reversed / undone
	EntryRoomUnallocated   = 150 // room unallocated from reservation
	EntryRoomAllocated     = 160 // room allocated to reservation
)

// MovementItem is one cpmsfoh_GetMovements_MovementItem row.
type MovementItem struct {
	TransID              int64  `xml:"TransID"`
	EntryType            int    `xml:"EntryType"`
	EntryTimeStamp       string `xml:"EntryTimeStamp"`
	RoomID               string `xml:"RoomID"`
	BookRef              string `xml:"BookRef"`
	RoomPickID           string `xml:"RoomPickID"`
	FolioID              string `xml:"FolioID"`
	Salutation           string `xml:"Salutation"`
	Forename             string `xml:"Forename"`
	Surname              string `xml:"Surname"`
	DepartureDate        string `xml:"DepartureDate"` // YYYY-MM-DD; absent on some movement types
	AlarmTime            string `xml:"AlarmTime"`
	InterfacePostingMode string `xml:"InterfacePostingMode"`
	ProfileNationality   string `xml:"ProfileNationality"`

	// Old room for EntryRoomMove (30).
	OldRoomID string `xml:"RoomMove>OldRoom>RoomID"`
}

// BookingItem is one guest from a pmsbkg_BookingSearch result (one item per guest).
type BookingItem struct {
	BookRef       string
	RoomID        string
	Forename      string
	Surname       string
	ArrivalDate   string // YYYY-MM-DD (trimmed from dateTime)
	DepartureDate string // YYYY-MM-DD
}

// bookingSearchResp is the internal XML decode target for pmsbkg_BookingSearchResponse.
type bookingSearchResp struct {
	Reservations []bookingReservation `xml:"Body>pmsbkg_BookingSearchResponse>SearchResults>Reservations>Reservation"`
}

type bookingReservation struct {
	RoomId    string         `xml:"RoomId"`
	BookRef   string         `xml:"BookRef"`
	Arrival   string         `xml:"Arrival"`   // 2006-01-02T15:04:05
	Departure string         `xml:"Departure"` // 2006-01-02T15:04:05
	Contact   bookingProfile `xml:"Contact"`
	Guests    struct {
		Items []bookingProfile `xml:"Guest"`
	} `xml:"Guests"`
}

type bookingProfile struct {
	Forename string `xml:"Forename"`
	Surname  string `xml:"Surname"`
}
