// Package domain holds Tide's rules that need no database: IP trust, visitor
// identity, sessions, classification and the normalized observation.
package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Trust is how far an observed client address can be believed.
type Trust int16

const (
	// TrustUnknown means no address was observed.
	TrustUnknown Trust = 0
	// TrustUnverified is an address nobody vouched for, such as a legacy line's header copy.
	TrustUnverified Trust = 1
	// TrustOrigin is a service's client_ip, verified through its configured ingress.
	TrustOrigin Trust = 2
	// TrustEdge is the address Cloudflare itself reports.
	TrustEdge Trust = 3
)

// String names the level as the API shows it.
func (t Trust) String() string {
	switch t {
	case TrustUnverified:
		return "unverified"
	case TrustOrigin:
		return "origin_verified"
	case TrustEdge:
		return "edge"
	}
	return "unknown"
}

// Associable reports whether an address at this trust may define a visitor.
func (t Trust) Associable() bool { return t >= TrustOrigin }

// ParseIP normalizes an address: IPv4-mapped as IPv4, no zone, no port.
func ParseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, perr := netip.ParseAddrPort(s)
		if perr != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsUnspecified() {
		return netip.Addr{}, false
	}
	return a, true
}

// EpochLength is a visitor window: fixed 90-day UTC periods counted from the Unix epoch.
const EpochLength = 90 * 24 * time.Hour

// IdentityVersion is part of every visitor ID; a new derivation means a new version.
const IdentityVersion = 1

// EpochOf is the visitor window holding t.
func EpochOf(t time.Time) int64 {
	secs := int64(EpochLength / time.Second)
	u := t.UTC().Unix()
	if u < 0 {
		return (u - secs + 1) / secs
	}
	return u / secs
}

// EpochBounds is the half-open interval [start, end) of a window.
func EpochBounds(epoch int64) (time.Time, time.Time) {
	secs := int64(EpochLength / time.Second)
	start := time.Unix(epoch*secs, 0).UTC()
	return start, start.Add(EpochLength)
}

// VisitorID is HMAC-SHA256(key, version|epoch|ip), 128 bits in hex: opaque, and never linked across windows.
func VisitorID(key []byte, epoch int64, ip netip.Addr) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "tide-visitor|v%d|%d|%s", IdentityVersion, epoch, ip.String())
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// SuppressionKey is the keyed digest a deleted address is remembered by, so replays stay deleted.
func SuppressionKey(key []byte, ip netip.Addr) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "tide-suppress|v1|%s", ip.String())
	return hex.EncodeToString(m.Sum(nil))
}

// VisitorLabel is the short display name; it may repeat, so the ID is always the key.
func VisitorLabel(id string) string {
	if len(id) < 4 {
		return "Visitor #" + strings.ToUpper(id)
	}
	return "Visitor #" + strings.ToUpper(id[:4]) + "…"
}

// SessionID derives from the visitor and the session's first meaningful event, so a rebuild keeps it.
func SessionID(visitorID, firstEventID string) string {
	sum := sha256.Sum256([]byte("tide-session|" + visitorID + "|" + firstEventID))
	return hex.EncodeToString(sum[:16])
}

// EventID derives from the first observation's source key.
func EventID(source, partition, externalKey string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + partition + "\x00" + externalKey))
	return hex.EncodeToString(sum[:16])
}
