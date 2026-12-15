package ippolicy

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{in: "203.0.113.7", want: "203.0.113.7", ok: true},
		{in: " 203.0.113.7 ", want: "203.0.113.7", ok: true},
		{in: "203.0.113.7:54321", want: "203.0.113.7", ok: true},
		{in: "[2001:DB8::1]:443", want: "2001:db8::1", ok: true},
		{in: "::ffff:192.0.2.9", want: "192.0.2.9", ok: true},
		{in: "fe80::1%eth0", ok: false},
		{in: "", ok: false},
		{in: "not-an-ip", ok: false},
	}
	for _, tc := range cases {
		got, ok := Normalize(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseAndContains(t *testing.T) {
	cases := []struct {
		raw        string
		want       string
		ip         string
		contains   bool
		shouldFail bool
	}{
		{raw: "203.0.113.7", want: "203.0.113.7/32", ip: "203.0.113.7", contains: true},
		{raw: "203.0.113.9/24", want: "203.0.113.0/24", ip: "203.0.113.200", contains: true},
		{raw: "203.0.113.0/24", want: "203.0.113.0/24", ip: "203.0.114.1", contains: false},
		{raw: "2001:DB8::1", want: "2001:db8::1/128", ip: "2001:db8::1", contains: true},
		{raw: "2001:db8:1234::1/64", want: "2001:db8:1234::/64", ip: "2001:db8:1234::abcd", contains: true},
		{raw: "2001:db8:1234::/64", want: "2001:db8:1234::/64", ip: "2001:db8:1235::1", contains: false},
		{raw: "fe80::1%eth0", shouldFail: true},
		{raw: "", shouldFail: true},
	}
	for _, tc := range cases {
		got, err := NormalizePrefix(tc.raw)
		if tc.shouldFail {
			if err == nil {
				t.Errorf("NormalizePrefix(%q) succeeded with %q, want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizePrefix(%q): %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizePrefix(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if got := Contains(tc.want, tc.ip); got != tc.contains {
			t.Errorf("Contains(%q, %q) = %v, want %v", tc.want, tc.ip, got, tc.contains)
		}
	}
}

func TestPeerIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.4:1234":   "203.0.113.4",
		"[2001:db8::4]:1234": "2001:db8::4",
		"127.0.0.1:8080":     "127.0.0.1",
		"not-an-address":     "",
		"":                   "",
	}
	for in, want := range cases {
		if got := PeerIP(in); got != want {
			t.Errorf("PeerIP(%q) = %q, want %q", in, got, want)
		}
	}
}
