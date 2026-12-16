// Package geoip provides optional, local-only IP metadata enrichment for
// the risk center. It never performs network lookups and never gates a
// license request: missing databases, unknown addresses and decode errors
// all fail open.
package geoip

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

const maxDatabases = 8

// Result is the normalized subset of IP metadata exposed to risk rules.
// Empty strings mean the selected database had no value for that field.
type Result struct {
	ASN          string
	Organization string
	CountryCode  string
	Region       string
	IsHosting    bool
	IsProxy      bool
	IsVPN        bool
	IsTor        bool
}

// Provider looks up local IP metadata. Implementations must not block on
// network I/O and must return ok=false when no classification exists.
type Provider interface {
	Lookup(ip string) (Result, bool)
	Source() string
	Available() bool
}

// Disabled is the safe default when enrichment is not configured.
type Disabled struct{}

func (Disabled) Lookup(string) (Result, bool) { return Result{}, false }
func (Disabled) Source() string               { return "" }
func (Disabled) Available() bool              { return false }

// MMDB is an immutable in-process view of one or more MaxMind DB files.
// The file set can include GeoLite2/GeoIP2 City, ISP/ASN and Anonymous IP
// databases; results are merged in deterministic file-name order.
type MMDB struct {
	readers []*maxminddb.Reader
	source  string
}

type subdivision struct {
	ISOCode string `maxminddb:"iso_code"`
}

type mmdbRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
	RepresentedCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"represented_country"`
	Subdivisions []subdivision `maxminddb:"subdivisions"`
	Traits       struct {
		IsHostingProvider  bool `maxminddb:"is_hosting_provider"`
		IsPublicProxy      bool `maxminddb:"is_public_proxy"`
		IsAnonymousProxy   bool `maxminddb:"is_anonymous_proxy"`
		IsAnonymousVPN     bool `maxminddb:"is_anonymous_vpn"`
		IsVPN              bool `maxminddb:"is_vpn"`
		IsTorExitNode      bool `maxminddb:"is_tor_exit_node"`
		IsTor              bool `maxminddb:"is_tor"`
		IsLegitimateProxy  bool `maxminddb:"is_legitimate_proxy"`
		IsAnonymous        bool `maxminddb:"is_anonymous"`
		IsResidentialProxy bool `maxminddb:"is_residential_proxy"`
		IsHosting          bool `maxminddb:"is_hosting"`
		IsProxy            bool `maxminddb:"is_proxy"`
	} `maxminddb:"traits"`

	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`

	// Flat aliases accepted from custom, combined MMDB builds.
	CountryCode  string `maxminddb:"country_code"`
	ASNNumber    uint   `maxminddb:"asn_number"`
	ASNText      string `maxminddb:"asn"`
	Organization string `maxminddb:"organization"`
	Region       string `maxminddb:"region"`
	IsHosting    bool   `maxminddb:"is_hosting"`
	IsProxy      bool   `maxminddb:"is_proxy"`
	IsVPN        bool   `maxminddb:"is_vpn"`
	IsTor        bool   `maxminddb:"is_tor"`
}

// Open loads a single .mmdb file or every .mmdb file directly inside a
// directory. A missing or invalid configured database is an error; the
// caller decides whether to degrade to Disabled.
func Open(path string) (*MMDB, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("mmdb path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat mmdb path: %w", err)
	}
	paths := []string{path}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, fmt.Errorf("read mmdb directory: %w", err)
		}
		paths = paths[:0]
		for _, entry := range entries {
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".mmdb") {
				continue
			}
			paths = append(paths, filepath.Join(path, entry.Name()))
		}
		sort.Strings(paths)
		if len(paths) > maxDatabases {
			paths = paths[:maxDatabases]
		}
	}
	if len(paths) == 0 {
		return nil, errors.New("no .mmdb files found")
	}

	out := &MMDB{readers: make([]*maxminddb.Reader, 0, len(paths))}
	all := sha256.New()
	closeAll := func() {
		for _, r := range out.readers {
			_ = r.Close()
		}
	}
	for _, file := range paths {
		reader, err := maxminddb.Open(file)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("open %s: %w", filepath.Base(file), err)
		}
		out.readers = append(out.readers, reader)
		sum, err := fileSHA256(file)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("hash %s: %w", filepath.Base(file), err)
		}
		_, _ = io.WriteString(all, filepath.Base(file))
		_, _ = all.Write([]byte{0})
		_, _ = all.Write([]byte(sum))
	}
	out.source = "mmdb:" + hex.EncodeToString(all.Sum(nil))
	return out, nil
}

// Lookup merges all loaded databases. Unknown addresses return ok=false,
// while partial information from any matching database is retained.
func (m *MMDB) Lookup(rawIP string) (Result, bool) {
	if m == nil || len(m.readers) == 0 {
		return Result{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return Result{}, false
	}
	addr = addr.Unmap()
	ip := net.IP(addr.AsSlice())
	var out Result
	found := false
	for _, reader := range m.readers {
		var record mmdbRecord
		if err := reader.Lookup(ip, &record); err != nil {
			// A decode mismatch in one auxiliary database must not drop
			// metadata that another local database can provide.
			continue
		}
		r, ok := resultFromRecord(record)
		if !ok {
			continue
		}
		found = true
		mergeResult(&out, r)
	}
	return out, found
}

func (m *MMDB) Source() string  { return m.source }
func (m *MMDB) Available() bool { return m != nil && len(m.readers) > 0 }

// Close releases the memory-mapped database readers.
func (m *MMDB) Close() error {
	if m == nil {
		return nil
	}
	var first error
	for _, reader := range m.readers {
		if err := reader.Close(); err != nil && first == nil {
			first = err
		}
	}
	m.readers = nil
	return first
}

func resultFromRecord(record mmdbRecord) (Result, bool) {
	country := strings.ToUpper(strings.TrimSpace(record.Country.ISOCode))
	if country == "" {
		country = strings.ToUpper(strings.TrimSpace(record.RegisteredCountry.ISOCode))
	}
	if country == "" {
		country = strings.ToUpper(strings.TrimSpace(record.RepresentedCountry.ISOCode))
	}
	if country == "" {
		country = strings.ToUpper(strings.TrimSpace(record.CountryCode))
	}
	region := ""
	if len(record.Subdivisions) > 0 {
		region = strings.ToUpper(strings.TrimSpace(record.Subdivisions[0].ISOCode))
	}
	if region == "" {
		region = strings.ToUpper(strings.TrimSpace(record.Region))
	}
	asn := ""
	switch {
	case record.AutonomousSystemNumber > 0:
		asn = strconv.FormatUint(uint64(record.AutonomousSystemNumber), 10)
	case record.ASNNumber > 0:
		asn = strconv.FormatUint(uint64(record.ASNNumber), 10)
	default:
		asn = strings.TrimSpace(record.ASNText)
		asn = strings.TrimPrefix(strings.ToUpper(asn), "AS")
	}
	org := strings.TrimSpace(record.AutonomousSystemOrganization)
	if org == "" {
		org = strings.TrimSpace(record.Organization)
	}
	out := Result{
		ASN: asn, Organization: org, CountryCode: country, Region: region,
		IsHosting: record.Traits.IsHostingProvider || record.Traits.IsHosting || record.IsHosting,
		IsProxy: record.Traits.IsPublicProxy || record.Traits.IsAnonymousProxy ||
			record.Traits.IsProxy || record.Traits.IsResidentialProxy ||
			record.IsProxy,
		IsVPN: record.Traits.IsAnonymousVPN || record.Traits.IsVPN || record.IsVPN,
		IsTor: record.Traits.IsTorExitNode || record.Traits.IsTor || record.IsTor,
	}
	if record.Traits.IsAnonymous {
		out.IsProxy = true
	}
	ok := out.ASN != "" || out.Organization != "" || out.CountryCode != "" || out.Region != "" ||
		out.IsHosting || out.IsProxy || out.IsVPN || out.IsTor
	return out, ok
}

func mergeResult(dst *Result, src Result) {
	if dst.ASN == "" {
		dst.ASN = src.ASN
	}
	if dst.Organization == "" {
		dst.Organization = src.Organization
	}
	if dst.CountryCode == "" {
		dst.CountryCode = src.CountryCode
	}
	if dst.Region == "" {
		dst.Region = src.Region
	}
	dst.IsHosting = dst.IsHosting || src.IsHosting
	dst.IsProxy = dst.IsProxy || src.IsProxy
	dst.IsVPN = dst.IsVPN || src.IsVPN
	dst.IsTor = dst.IsTor || src.IsTor
}

func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
