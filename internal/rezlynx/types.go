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
// XML element local-names are matched namespace-agnostically by the decoder.
//
// NOTE: field set verified against the sample payload in pmsfoh_GetMovements.txt.
// Re-check once you see real sandbox responses; add fields (e.g. RoomMove/OldRoom)
// as your logic needs them.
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
	AlarmTime            string `xml:"AlarmTime"`
	InterfacePostingMode string `xml:"InterfacePostingMode"`
	ProfileNationality   string `xml:"ProfileNationality"`

	// Old room for EntryRoomMove (30). Parsed from the nested RoomMove/OldRoom block.
	OldRoomID string `xml:"RoomMove>OldRoom>RoomID"`
}
