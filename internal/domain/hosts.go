package domain

import (
	"net"
	"regexp"
	"strings"
	"time"
)

// Analytics policies a service's label gives its hostnames.
const (
	AnalyticsAudience    = "audience"
	AnalyticsOperational = "operational-only"
)

// HostOwner is a project that held a hostname from Since (nil: from the start) until the next owner's Since.
type HostOwner struct {
	Since     *time.Time
	Project   string
	Analytics string
}

// Operational reports a host whose traffic isn't audience traffic: kept and counted, but left out of
// visitors, sessions and engagement.
func (o HostOwner) Operational() bool { return o.Analytics == AnalyticsOperational }

// HostOwners are each hostname's owners, oldest first.
type HostOwners map[string][]HostOwner

// At is the owner of host at t, trying the host without "www." when it has no owner of its own.
func (h HostOwners) At(host string, t time.Time) (HostOwner, bool) {
	list, ok := h[host]
	if !ok {
		list, ok = h[strings.TrimPrefix(host, "www.")]
	}
	if !ok || len(list) == 0 {
		return HostOwner{}, false
	}
	owner := list[0]
	for _, o := range list[1:] {
		if o.Since != nil && o.Since.After(t) {
			break
		}
		owner = o
	}
	return owner, true
}

// Spans are host's owners with when each one's hold ends (nil: still holding), as At resolves them.
func (h HostOwners) Spans(host string) (owners []HostOwner, until []*time.Time) {
	list, ok := h[host]
	if !ok {
		list = h[strings.TrimPrefix(host, "www.")]
	}
	for i, o := range list {
		owners = append(owners, o)
		var end *time.Time
		if i+1 < len(list) {
			end = list[i+1].Since
		}
		until = append(until, end)
	}
	return owners, until
}

var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// HostName lowercases a hostname and drops a trailing dot; false unless it's a DNS name with a dot,
// not an address.
func HostName(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if len(h) > 253 || !hostPattern.MatchString(h) || net.ParseIP(h) != nil {
		return "", false
	}
	return h, true
}
