package reporter

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
)

// Fingerprint returns a stable, anonymous InstanceID for this machine, scoped
// to a single product. It implements the scheme from client-integration.md §3:
//
//	sha256(machine-id + "|" + product)
//
// so the same hardware reporting for two different products yields two distinct
// IDs, and the raw machine-id is never sent over the wire.
//
// The machine-id is resolved in this order:
//  1. /etc/machine-id            (systemd)
//  2. /var/lib/dbus/machine-id   (dbus)
//  3. a random UUID persisted at fallbackPath (created once, mode 0600)
//  4. hostname + first MAC       (last resort, if fallbackPath is unwritable)
//
// Pass the product code (e.g. "fias-samsung-cm") and a path next to the
// product's config for the fallback file (e.g. ".../machine_id"). fallbackPath
// may be "" to skip persistence, but a stable file is strongly recommended on
// hosts without a machine-id (containers, cloned VMs).
func Fingerprint(product, fallbackPath string) string {
	id := readMachineID()
	if id == "" {
		id = persistedID(fallbackPath)
	}
	if id == "" {
		host, _ := os.Hostname()
		id = host + "|" + firstMAC()
	}
	h := sha256.Sum256([]byte(id + "|" + product))
	return hex.EncodeToString(h[:])
}

// readMachineID returns the OS machine-id, or "" if none is available.
func readMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

// persistedID reads a random ID from path, creating it on first use (mode 0600).
// Returns "" if path is empty or cannot be read/created.
func persistedID(path string) string {
	if path == "" {
		return ""
	}
	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	id := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(id), 0600); err != nil {
		return "" // unwritable: caller falls back to hostname+MAC
	}
	return id
}

// MachineID returns a stable, anonymous identifier for this machine derived
// from the hostname and first non-loopback MAC address. The result is a
// lowercase hex string (64 chars).
//
// Deprecated: prefer Fingerprint, which is product-scoped and uses the OS
// machine-id with a persisted fallback (hostname/MAC can change on the same
// host). MachineID remains for backward compatibility.
func MachineID() string {
	host, _ := os.Hostname()
	mac := firstMAC()
	h := sha256.Sum256([]byte(host + "|" + mac))
	return fmt.Sprintf("%x", h)
}

func firstMAC() string {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		return iface.HardwareAddr.String()
	}
	return "no-mac"
}
