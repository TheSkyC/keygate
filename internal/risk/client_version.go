package risk

import (
	"context"
	"strings"

	"golang.org/x/mod/semver"
)

// ClientVersionHeader is the optional, unauthenticated SDK metadata header
// read by the public license routes. It is advisory only: malformed or
// missing values must never block a license request.
const ClientVersionHeader = "X-Keygate-Client-Version"

const maxClientVersionLength = 64

type clientVersionContextKey struct{}

// NormalizeClientVersion accepts a plain or v-prefixed semantic version
// (including prerelease/build metadata) and returns its canonical form.
func NormalizeClientVersion(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxClientVersionLength {
		return "", false
	}
	raw = strings.TrimPrefix(raw, "v")
	raw = strings.TrimPrefix(raw, "V")
	if !semver.IsValid("v" + raw) {
		return "", false
	}
	canonical := strings.TrimPrefix(semver.Canonical("v"+raw), "v")
	if canonical == "" {
		return "", false
	}
	return canonical, true
}

// ClientVersionBelow compares two valid semantic versions. Invalid input
// answers false so a policy can fail open instead of treating unknown
// values as outdated.
func ClientVersionBelow(version, floor string) bool {
	v, vok := NormalizeClientVersion(version)
	f, fok := NormalizeClientVersion(floor)
	if !vok || !fok {
		return false
	}
	return semver.Compare("v"+v, "v"+f) < 0
}

// WithClientVersion stores a normalized client version in the request
// context without changing the SDK API payload.
func WithClientVersion(ctx context.Context, version string) context.Context {
	v, ok := NormalizeClientVersion(version)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, clientVersionContextKey{}, v)
}

// ClientVersionFromContext returns the normalized version captured by
// middleware, or an empty string when no valid header was supplied.
func ClientVersionFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(clientVersionContextKey{}).(string)
	return v
}
