package license

import "strings"

// KeyDisplay is the non-credential representation of a license key used by
// destructive admin flows. Short custom keys never expose their whole value
// through Hint; callers that need to render a row should use Masked.
type KeyDisplay struct {
	Prefix string
	Hint   string
	Masked string
}

// DisplayKey derives safe display fields from a plaintext key. Generated keys
// keep their product prefix and last four characters, like the existing admin
// list. Custom keys get only a first/last mask and no hint: their value was
// chosen by an operator and may be short, so retaining a trailing hint would
// reveal a disproportionate part of the credential in list, preview and audit
// responses.
func DisplayKey(key string) KeyDisplay {
	r := []rune(key)
	if len(r) == 0 {
		return KeyDisplay{Masked: "••••"}
	}
	if prefix := KeyPrefix(key); prefix != "" {
		hint := string(r[len(r)-4:])
		return KeyDisplay{
			Prefix: prefix,
			Hint:   hint,
			Masked: prefix + "-••••-" + hint,
		}
	}

	switch len(r) {
	case 1:
		return KeyDisplay{Masked: "•"}
	case 2:
		return KeyDisplay{Masked: string(r[0]) + "•"}
	case 3:
		return KeyDisplay{Masked: string(r[0]) + "••"}
	case 4:
		return KeyDisplay{Masked: string(r[0]) + "••" + string(r[3])}
	default:
		return KeyDisplay{Masked: string(r[0]) + "••" + string(r[len(r)-1])}
	}
}

// KeyMasked is the compact form used when only one display field is needed.
func KeyMasked(key string) string {
	return DisplayKey(strings.TrimSpace(key)).Masked
}
