package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResultFromMaxMindRecord(t *testing.T) {
	var rec mmdbRecord
	rec.Country.ISOCode = "us"
	rec.Subdivisions = []subdivision{{ISOCode: "ca"}}
	rec.AutonomousSystemNumber = 64512
	rec.AutonomousSystemOrganization = "Example Network"
	rec.Traits.IsHostingProvider = true
	rec.Traits.IsAnonymousVPN = true
	rec.Traits.IsTorExitNode = true

	got, ok := resultFromRecord(rec)
	if !ok {
		t.Fatal("record should be recognized")
	}
	if got.CountryCode != "US" || got.Region != "CA" || got.ASN != "64512" ||
		got.Organization != "Example Network" || !got.IsHosting || !got.IsVPN || !got.IsTor {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestResultFromFlatRecordAndMerge(t *testing.T) {
	var rec mmdbRecord
	rec.CountryCode = "de"
	rec.ASNText = "as3320"
	rec.Organization = "Deutsche Telekom"
	rec.IsProxy = true
	got, ok := resultFromRecord(rec)
	if !ok || got.CountryCode != "DE" || got.ASN != "3320" || !got.IsProxy {
		t.Fatalf("flat record result = %+v, ok=%v", got, ok)
	}
	dst := Result{CountryCode: "FR", IsTor: true}
	mergeResult(&dst, got)
	if dst.CountryCode != "FR" || dst.ASN != "3320" || !dst.IsProxy || !dst.IsTor {
		t.Fatalf("merged result = %+v", dst)
	}
}

func TestOpenRejectsMissingAndEmptyPaths(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty path should fail")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Fatal("missing database should fail")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("directory without mmdb files should fail")
	}
}

func TestDisabledProviderFailsOpen(t *testing.T) {
	var p Provider = Disabled{}
	if p.Available() || p.Source() != "" {
		t.Fatalf("disabled provider advertised availability: %q", p.Source())
	}
	if _, ok := p.Lookup("203.0.113.10"); ok {
		t.Fatal("disabled provider returned a match")
	}
}
