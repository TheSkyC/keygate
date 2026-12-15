// Package ippolicy contains the canonical IP and CIDR handling used by
// license IP auditing and policies. Every IP that reaches the database
// should pass through Normalize first, so limits compare one spelling
// per address and audit rows are stable across IPv4-mapped IPv6 forms.
package ippolicy

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

var (
	// ErrEmpty means the caller supplied no address or prefix.
	ErrEmpty = errors.New("IP address is required")
	// ErrZone means an IPv6 zone was supplied. Zones are host-local and
	// never meaningful for a server-side license policy.
	ErrZone = errors.New("IPv6 zones are not allowed")
)

// Normalize canonicalizes a single IP address. It accepts plain addresses
// and host:port forms, strips an IPv6 zone, and unmaps IPv4-mapped IPv6
// addresses (::ffff:192.0.2.1 becomes 192.0.2.1).
func Normalize(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		return canonicalAddr(addr), true
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		if ap.Addr().Zone() != "" {
			return "", false
		}
		return canonicalAddr(ap.Addr()), true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
			return canonicalAddr(addr), true
		}
	}
	return "", false
}

// ParsePrefix parses an IPv4/IPv6 address or CIDR and returns the masked
// network prefix. A single address gains its full prefix length (/32 or
// /128). The returned prefix is safe for Prefix.Contains checks.
func ParsePrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, ErrEmpty
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, ErrZone
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, errors.New("IPv4-mapped IPv6 prefixes are not allowed")
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, ErrZone
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// NormalizePrefix returns the canonical CIDR form of raw.
func NormalizePrefix(raw string) (string, error) {
	p, err := ParsePrefix(raw)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// Contains reports whether the normalized IP is inside prefix. Invalid
// inputs simply do not match.
func Contains(prefix, ip string) bool {
	p, err := ParsePrefix(prefix)
	if err != nil {
		return false
	}
	addr, ok := parseAddr(ip)
	if !ok {
		return false
	}
	return p.Contains(addr)
}

// PeerIP extracts the direct peer address from a net/http RemoteAddr.
// It is stored separately from the trusted-proxy-aware client IP so an
// administrator can notice a proxy that is not passing client addresses.
func PeerIP(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		remoteAddr = host
	}
	ip, _ := Normalize(remoteAddr)
	return ip
}

func canonicalAddr(addr netip.Addr) string {
	return addr.WithZone("").Unmap().String()
}

func parseAddr(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
