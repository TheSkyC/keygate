package license

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

const MaxCustomKeyLength = 128

var keyTemplateVariable = regexp.MustCompile(`\{([A-Z_]+)\}`)

// GenerateKey creates a high-entropy license key: PREFIX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
// 32 random chars from a 32-char alphabet = 160 bits of entropy.
func GenerateKey(prefix string) string {
	if prefix == "" {
		prefix = "KG"
	}
	segments := make([]string, 4)
	for i := range segments {
		segments[i] = randomSegment(8)
	}
	return prefix + "-" + strings.Join(segments, "-")
}

// KeyPrefix is the first segment of a key this package generated: the
// prefix of the product that issued it, whatever that product's prefix
// is now. Empty for any other key, such as one imported from another
// system, where the first segment may be part of the secret.
func KeyPrefix(key string) string {
	segments := strings.Split(key, "-")
	if len(segments) != 5 || !isPrefix(segments[0]) {
		return ""
	}
	for _, seg := range segments[1:] {
		if len(seg) != 8 || strings.Trim(seg, alphabet) != "" {
			return ""
		}
	}
	return segments[0]
}

// isPrefix reports whether s has the shape of a product's prefix: 2 to
// 8 uppercase letters or digits.
func isPrefix(s string) bool {
	if len(s) < 2 || len(s) > 8 {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// HashKey returns a SHA-256 hash of the license key for secure storage.
func HashKey(key string) string {
	h := sha256.Sum256([]byte(normalizeKey(key)))
	return hex.EncodeToString(h[:])
}

// NormalizeCustomKey applies the canonical form used by every
// administrator-supplied key. Keys are case-insensitive at lookup time
// already (HashKey normalizes them), so storing and displaying the
// uppercase form avoids two visually identical keys in the admin UI.
func NormalizeCustomKey(raw string) (string, error) {
	key := strings.ToUpper(strings.TrimSpace(raw))
	if key == "" {
		return "", fmt.Errorf("license key must not be empty")
	}
	if len(key) > MaxCustomKeyLength {
		return "", fmt.Errorf("license key must be at most %d characters", MaxCustomKeyLength)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return "", fmt.Errorf("license key may contain only letters, digits, '-' and '_'")
		}
	}
	return key, nil
}

// KeyTemplateContext is the deterministic input used to expand one key
// template. BatchID must be stable for the whole batch: it is what keeps
// FREE-{batch}-{seq} distinct between two otherwise identical batches.
type KeyTemplateContext struct {
	BatchID  string
	Sequence int
	Count    int
	Now      time.Time
}

// NormalizeKeyTemplate validates the small placeholder language exposed
// by the admin batch API. It deliberately supports no expressions or
// regular expressions: templates are expanded literally.
func NormalizeKeyTemplate(raw string, count int) (string, error) {
	template := strings.ToUpper(strings.TrimSpace(raw))
	if count < 1 {
		return "", fmt.Errorf("count must be at least 1")
	}
	if template == "" {
		return "", fmt.Errorf("key template must not be empty")
	}
	if len(template) > MaxCustomKeyLength {
		return "", fmt.Errorf("key template must be at most %d characters", MaxCustomKeyLength)
	}

	varying := false
	skeleton := keyTemplateVariable.ReplaceAllStringFunc(template, func(match string) string {
		switch match {
		case "{RANDOM}", "{SEQ}", "{BATCH}":
			varying = true
		case "{DATE}":
		default:
			return match
		}
		return "X"
	})
	if strings.Contains(skeleton, "{") || strings.Contains(skeleton, "}") {
		return "", fmt.Errorf("key template contains an unknown or malformed placeholder")
	}
	if _, err := NormalizeCustomKey(skeleton); err != nil {
		return "", fmt.Errorf("key template: %w", err)
	}
	if count > 1 && !varying {
		return "", fmt.Errorf("a multi-key template needs {random}, {seq}, or {batch}")
	}
	return template, nil
}

// ExpandKeyTemplate expands one normalized template for a batch item.
// {seq} is zero-padded to at least four digits, widening automatically
// for batches of 10,000 or more.
func ExpandKeyTemplate(template string, ctx KeyTemplateContext) (string, error) {
	template, err := NormalizeKeyTemplate(template, ctx.Count)
	if err != nil {
		return "", err
	}
	if ctx.Sequence < 1 || ctx.Sequence > ctx.Count {
		return "", fmt.Errorf("sequence must be between 1 and %d", ctx.Count)
	}
	batch := strings.ToUpper(strings.ReplaceAll(ctx.BatchID, "-", ""))
	if len(batch) > 8 {
		batch = batch[:8]
	}
	if batch == "" {
		return "", fmt.Errorf("batch id must not be empty")
	}
	if ctx.Now.IsZero() {
		ctx.Now = time.Now()
	}
	width := max(4, len(strconv.Itoa(ctx.Count)))
	rendered := strings.NewReplacer(
		"{RANDOM}", randomSegment(8),
		"{SEQ}", fmt.Sprintf("%0*d", width, ctx.Sequence),
		"{BATCH}", batch,
		"{DATE}", ctx.Now.UTC().Format("20060102"),
	).Replace(template)
	return NormalizeCustomKey(rendered)
}

// normalizeKey strips whitespace and uppercases for consistent hashing.
func normalizeKey(key string) string {
	return strings.ToUpper(strings.TrimSpace(key))
}

func randomSegment(n int) string {
	// Rejection sampling avoids modulo bias: only byte values below the
	// largest multiple of the alphabet length are used. With the current
	// 32 characters that is every byte, but the bound follows the
	// alphabet so a change to it cannot bring the bias back.
	const maxUnbiased = 256 - 256%len(alphabet)
	out := make([]byte, n)
	buf := make([]byte, 1)
	for i := 0; i < n; {
		if _, err := rand.Read(buf); err != nil {
			panic(fmt.Sprintf("crypto/rand: %v", err))
		}
		if int(buf[0]) >= maxUnbiased {
			continue // reject biased values
		}
		out[i] = alphabet[buf[0]%byte(len(alphabet))]
		i++
	}
	return string(out)
}
