package rezlynx

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const namespace = "http://tempuri.org/RLXSOAP19/RLXSOAP19"

// Credentials are the session-login fields used by LogIn (SOAP 1.1).
type Credentials struct {
	SiteID       string
	InterfaceID  string
	OperatorCode string
	Password     string
}

type Client struct {
	endpoint string
	creds    Credentials
	http     *http.Client
	Logger   *log.Logger // optional; set for verbose debug output
}

func NewClient(endpoint string, creds Credentials) *Client {
	return &Client{
		endpoint: endpoint,
		creds:    creds,
		http:     &http.Client{Timeout: 30 * time.Second},
	}
}

// LogIn opens a session and returns the SessionID used by other methods.
func (c *Client) LogIn(ctx context.Context) (string, error) {
	inner := fmt.Sprintf(
		`<LogIn xmlns=%q><SiteID>%s</SiteID><InterfaceID>%s</InterfaceID><OperatorCode>%s</OperatorCode><Password>%s</Password></LogIn>`,
		namespace, esc(c.creds.SiteID), esc(c.creds.InterfaceID), esc(c.creds.OperatorCode), esc(c.creds.Password),
	)
	data, err := c.doSOAP(ctx, "LogIn", envelope(inner))
	if err != nil {
		return "", err
	}
	if f := soapFault(data); f != "" {
		return "", fmt.Errorf("login fault: %s", f)
	}
	// Rezlynx returns ExceptionCode/Description inside LogInResult, and the SessionID
	// as a sibling element at the LogInResponse level (observed from live sandbox).
	// We also try <Session> as an alternate element name.
	var env struct {
		Body struct {
			Resp struct {
				Result struct {
					ExCode string `xml:"ExceptionCode"`
					ExDesc string `xml:"ExceptionDescription"`
				} `xml:"LogInResult"`
				SessionID string `xml:"SessionID"`
				Session   string `xml:"Session"`
			} `xml:"LogInResponse"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(data, &env); err != nil {
		return "", fmt.Errorf("decode login: %w", err)
	}
	r := env.Body.Resp.Result
	if r.ExCode != "" && r.ExCode != "0" {
		return "", fmt.Errorf("login error %s: %s", r.ExCode, r.ExDesc)
	}
	sid := strings.TrimSpace(env.Body.Resp.SessionID)
	if sid == "" {
		sid = strings.TrimSpace(env.Body.Resp.Session)
	}
	if sid == "" {
		return "", fmt.Errorf("login: empty SessionID; raw: %s", truncate(data, 800))
	}
	return sid, nil
}

// LogOut closes a session.
func (c *Client) LogOut(ctx context.Context, sessionID string) error {
	inner := fmt.Sprintf(`<LogOut xmlns=%q><SessionID>%s</SessionID></LogOut>`, namespace, esc(sessionID))
	_, err := c.doSOAP(ctx, "LogOut", envelope(inner))
	return err
}

// GetMovements returns all movements with TransID greater than sinceTransID.
// Pass -1 to fetch only the last record logged (used to prime the cursor).
func (c *Client) GetMovements(ctx context.Context, sessionID string, sinceTransID int64) ([]MovementItem, error) {
	inner := fmt.Sprintf(
		`<pmsfoh_GetMovements xmlns=%q><SessionID>%s</SessionID><TransID>%d</TransID><IncludeMovieAccess>false</IncludeMovieAccess></pmsfoh_GetMovements>`,
		namespace, esc(sessionID), sinceTransID,
	)
	data, err := c.doSOAP(ctx, "pmsfoh_GetMovements", envelope(inner))
	if err != nil {
		return nil, err
	}
	if f := soapFault(data); f != "" {
		return nil, fmt.Errorf("getmovements fault: %s", f)
	}
	return parseMovements(data)
}

// BookingSearch returns all currently in-house (Resident) bedroom bookings with their guests.
// Returns one BookingItem per guest across all matching reservations.
//
// SessionID is passed at the element level (outside <Filters>) — the WSDL schema omits it
// but the server requires it (returns ExceptionCode 70007 without it).
func (c *Client) BookingSearch(ctx context.Context, sessionID string) ([]BookingItem, error) {
	inner := fmt.Sprintf(
		`<pmsbkg_BookingSearch xmlns=%q>`+
			`<SessionID>%s</SessionID>`+
			`<Filters>`+
			`<BookingStatus>`+
			`<BookingSearchBookingStatus>Resident</BookingSearchBookingStatus>`+
			`</BookingStatus>`+
			`<BookingType>Bedroom</BookingType>`+
			`<IncludeMasterBookings>false</IncludeMasterBookings>`+
			`</Filters>`+
			`</pmsbkg_BookingSearch>`,
		namespace, esc(sessionID),
	)
	data, err := c.doSOAP(ctx, "pmsbkg_BookingSearch", envelope(inner))
	if err != nil {
		return nil, err
	}
	if f := soapFault(data); f != "" {
		return nil, fmt.Errorf("bookingsearch fault: %s", f)
	}
	// Check for application-level error (e.g. ExceptionCode 70007 = session invalid).
	if apiErr := bookingSearchError(data); apiErr != "" {
		return nil, fmt.Errorf("bookingsearch: %s", apiErr)
	}
	items, err := parseBookings(data)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 && c.Logger != nil {
		c.Logger.Printf("BookingSearch: 0 results; raw=%s", truncate(data, 2000))
	}
	return items, nil
}

// doSOAP posts a SOAP 1.1 envelope and returns the response body.
func (c *Client) doSOAP(ctx context.Context, action, body string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", fmt.Sprintf("%q", namespace+"/"+action))

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		if f := soapFault(data); f != "" {
			return data, nil
		}
		return data, fmt.Errorf("%s: http %d: %s", action, resp.StatusCode, truncate(data, 400))
	}
	return data, nil
}

func parseMovements(data []byte) ([]MovementItem, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var items []MovementItem
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "cpmsfoh_GetMovements_MovementItem" {
			var it MovementItem
			if err := dec.DecodeElement(&it, &se); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
	}
	return items, nil
}

func parseBookings(data []byte) ([]BookingItem, error) {
	var resp bookingSearchResp
	if err := xml.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode bookingsearch: %w", err)
	}
	var items []BookingItem
	for _, res := range resp.Reservations {
		roomID := strings.TrimSpace(res.RoomId)
		bookRef := strings.TrimSpace(res.BookRef)
		arrival := dateOnly(res.Arrival)
		departure := dateOnly(res.Departure)

		// Collect all guests: the Contact (lead booker) plus any additional Guests.
		profiles := make([]bookingProfile, 0, 1+len(res.Guests.Items))
		if res.Contact.Surname != "" || res.Contact.Forename != "" {
			profiles = append(profiles, res.Contact)
		}
		profiles = append(profiles, res.Guests.Items...)

		for _, p := range profiles {
			items = append(items, BookingItem{
				BookRef:       bookRef,
				RoomID:        roomID,
				Forename:      strings.TrimSpace(p.Forename),
				Surname:       strings.TrimSpace(p.Surname),
				ArrivalDate:   arrival,
				DepartureDate: departure,
			})
		}
	}
	return items, nil
}

// dateOnly trims the time portion from a SOAP dateTime string (e.g. "2026-06-25T00:00:00" → "2026-06-25").
func dateOnly(dt string) string {
	if i := strings.IndexByte(dt, 'T'); i > 0 {
		return dt[:i]
	}
	return strings.TrimSpace(dt)
}

// bookingSearchError returns a non-empty string if the response contains an application-
// level ExceptionCode (e.g. 70007 = session invalid). Returns "" on success.
func bookingSearchError(data []byte) string {
	var resp struct {
		Code string `xml:"Body>pmsbkg_BookingSearchResponse>pmsbkg_BookingSearchResult>ExceptionCode"`
		Desc string `xml:"Body>pmsbkg_BookingSearchResponse>pmsbkg_BookingSearchResult>ExceptionDescription"`
	}
	if err := xml.Unmarshal(data, &resp); err != nil {
		return ""
	}
	if resp.Code == "" || resp.Code == "0" {
		return ""
	}
	return fmt.Sprintf("error %s: %s", resp.Code, resp.Desc)
}

func soapFault(data []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "faultstring" {
			var s string
			if dec.DecodeElement(&s, &se) == nil && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
}

func envelope(inner string) string {
	return `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` +
		` xmlns:xsd="http://www.w3.org/2001/XMLSchema"` +
		` xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Body>` + inner + `</soap:Body></soap:Envelope>`
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
