package rezlynx

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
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
	var env struct {
		Body struct {
			Resp struct {
				Result string `xml:"LogInResult"`
			} `xml:"LogInResponse"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(data, &env); err != nil {
		return "", fmt.Errorf("decode login: %w", err)
	}
	if env.Body.Resp.Result == "" {
		// Element name differs from assumption — surface raw so you can adjust the tag fast.
		return "", fmt.Errorf("login: empty SessionID; verify response element name. raw: %s", truncate(data, 400))
	}
	return env.Body.Resp.Result, nil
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
		// ASMX returns 500 with a SOAP fault body on errors — still parse it upstream.
		if f := soapFault(data); f != "" {
			return data, nil
		}
		return data, fmt.Errorf("%s: http %d: %s", action, resp.StatusCode, truncate(data, 400))
	}
	return data, nil
}

// parseMovements scans for every cpmsfoh_GetMovements_MovementItem element,
// regardless of the surrounding response/result wrapper element names.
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

// soapFault returns the faultstring if the body is a SOAP fault, else "".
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
