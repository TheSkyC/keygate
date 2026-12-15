package license

import "testing"

func TestDisplayKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want KeyDisplay
	}{
		{
			name: "generated key keeps prefix and tail",
			key:  "AB12-ABCDEFGH-JKLMNPQR-STUVWXYZ-23456789",
			want: KeyDisplay{
				Prefix: "AB12",
				Hint:   "6789",
				Masked: "AB12-••••-6789",
			},
		},
		{name: "empty", key: "", want: KeyDisplay{Masked: "••••"}},
		{name: "one rune", key: "A", want: KeyDisplay{Masked: "•"}},
		{name: "two runes", key: "AB", want: KeyDisplay{Masked: "A•"}},
		{name: "three runes", key: "ABC", want: KeyDisplay{Masked: "A••"}},
		{name: "four runes", key: "FREE", want: KeyDisplay{Masked: "F••E"}},
		{name: "custom key never exposes a hint", key: "CUSTOM-KEY-1234", want: KeyDisplay{Masked: "C••4"}},
		{name: "unicode custom key", key: "卡密测试", want: KeyDisplay{Masked: "卡••试"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DisplayKey(tc.key); got != tc.want {
				t.Fatalf("DisplayKey(%q) = %+v, want %+v", tc.key, got, tc.want)
			}
		})
	}
}

func TestKeyMaskedTrimsWhitespace(t *testing.T) {
	if got := KeyMasked("  FREE  "); got != "F••E" {
		t.Fatalf("KeyMasked = %q, want F••E", got)
	}
}
