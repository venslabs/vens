// Copyright 2025 venslabs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package sarif renders a Trivy report and the OWASP ratings of a vens VEX as
// SARIF 2.1.0, for GitHub code scanning and GitLab.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"

	"github.com/venslabs/vens/pkg/vexenricher"
)

const (
	schemaURI    = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	sarifVersion = "2.1.0"
	toolName     = "vens"
	toolURI      = "https://github.com/venslabs/vens"
	// fingerprintKey is the only partialFingerprints key GitHub reads.
	fingerprintKey = "primaryLocationLineHash"
	// maxDescription caps the description copied into each rule, so a report
	// with thousands of CVEs stays under the upload limits.
	maxDescription = 1000
	// missingImpact is the vens:impact-provenance value of a CVE whose
	// technical impacts were taken at their worst level.
	missingImpact = "missing-cvss-v3-fallback"
)

// Options carries what the report and the ratings do not say.
type Options struct {
	// ToolVersion is the vens version, left out when empty.
	ToolVersion string
	// VEXBOMLink is the BOM-Link of the VEX the ratings come from, left out
	// when empty.
	VEXBOMLink string
}

// Render writes report as SARIF, with the OWASP rating of each CVE taken from
// ratings. Each CVE, package and location becomes a result; a row the VEX does not
// rate keeps the scanner's severity and says so. The output carries no clock
// value and is sorted, so the same report and VEX always give the same bytes.
func Render(w io.Writer, report *trivytypes.Report, ratings *vexenricher.VEXEnricher, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(build(report, ratings, opts)); err != nil {
		return fmt.Errorf("failed to write SARIF: %w", err)
	}
	return nil
}

// entry is one result before sorting, with the band that orders it.
type entry struct {
	result Result
	band   band
	rated  bool
	// version is the installed version of the row kept, others those of the
	// rows merged into it.
	version string
	others  []string
}

// build turns the report into one SARIF run. The GitLab rules quoted in this
// file come from https://docs.gitlab.com/user/application_security/detect/sarif/.
func build(report *trivytypes.Report, ratings *vexenricher.VEXEnricher, opts Options) Log {
	rules := map[string]*Rule{}
	ruleBands := map[string]band{}
	var entries []entry
	seen := map[string]int{}

	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			ruleID := v.VulnerabilityID
			if v.PkgName != "" {
				ruleID += "/" + v.PkgName
			}
			uri, path := locationURI(report, res, v)
			e := newEntry(ruleID, uri, path, v, ratings)

			// One result per rule and location: GitLab identifies a finding by
			// its rule and its location and would drop a second one. The
			// merged rows' versions stay in the message.
			key := ruleID + "\x00" + uri
			if i, dup := seen[key]; dup {
				entries[i] = merge(entries[i], e)
			} else {
				seen[key] = len(entries)
				entries = append(entries, e)
			}

			if _, ok := rules[ruleID]; !ok {
				rules[ruleID] = newRule(ruleID, v)
			}
			if e.band > ruleBands[ruleID] {
				ruleBands[ruleID] = e.band
			}
		}
	}

	ruleIDs := make([]string, 0, len(rules))
	for id := range rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	ruleIndex := make(map[string]int, len(ruleIDs))
	sortedRules := make([]Rule, 0, len(ruleIDs))
	for i, id := range ruleIDs {
		ruleIndex[id] = i
		r := rules[id]
		// GitHub reads the severity on the rule, so a rule takes the highest
		// band of its results.
		r.Properties.SecuritySeverity = ruleBands[id].securitySeverity()
		sortedRules = append(sortedRules, *r)
	}

	// Most severe first: GitLab keeps only the first 5,000 results of a run.
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].band != entries[j].band {
			return entries[i].band > entries[j].band
		}
		if entries[i].result.RuleID != entries[j].result.RuleID {
			return entries[i].result.RuleID < entries[j].result.RuleID
		}
		return entries[i].result.Locations[0].PhysicalLocation.ArtifactLocation.URI <
			entries[j].result.Locations[0].PhysicalLocation.ArtifactLocation.URI
	})

	results := make([]Result, 0, len(entries))
	rated := 0
	for _, e := range entries {
		e.result.RuleIndex = ruleIndex[e.result.RuleID]
		if len(e.others) > 0 {
			e.result.Message.Text += " Also installed: " + strings.Join(e.others, ", ") + "."
			e.result.Properties["other-installed-versions"] = e.others
		}
		results = append(results, e.result)
		if e.rated {
			rated++
		}
	}

	props := map[string]any{
		"vens-rated":   rated,
		"vens-unrated": len(results) - rated,
	}
	if opts.VEXBOMLink != "" {
		props["vens-vex"] = opts.VEXBOMLink
	}

	return Log{
		Schema:  schemaURI,
		Version: sarifVersion,
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           toolName,
				Version:        opts.ToolVersion,
				InformationURI: toolURI,
				Rules:          sortedRules,
			}},
			Results:    results,
			Properties: props,
		}},
	}
}

// merge keeps the more severe of two results and the versions of both.
func merge(a, b entry) entry {
	if b.band > a.band {
		a, b = b, a
	}
	for _, v := range append([]string{b.version}, b.others...) {
		if v != "" && v != a.version && !slices.Contains(a.others, v) {
			a.others = append(a.others, v)
		}
	}
	return a
}

// rating is what the VEX says about one CVE.
type rating struct {
	band             band
	score            float64
	rated, scoreOnly bool
	vector           string
	provenance       string
}

func rateOf(v trivytypes.DetectedVulnerability, ratings *vexenricher.VEXEnricher) rating {
	var rt rating
	if ratings != nil {
		if s, ok := ratings.OWASPScorePerVulnID[v.VulnerabilityID]; ok {
			rt.score = s
			if b := parseBand(ratings.OWASPSeverityPerVulnID[v.VulnerabilityID]); b != bandUnknown {
				rt.band, rt.rated = b, true
				rt.vector = ratings.OWASPVectorPerVulnID[v.VulnerabilityID]
				rt.provenance = ratings.ImpactProvenancePerVulnID[v.VulnerabilityID]
			} else {
				// A score with no band: the level needs a band, so the
				// scanner's severity stands in and the message says so.
				rt.scoreOnly = true
			}
		}
	}
	if !rt.rated {
		rt.band = parseBand(scannerSeverity(v))
	}
	return rt
}

func newEntry(ruleID, uri, path string, v trivytypes.DetectedVulnerability, ratings *vexenricher.VEXEnricher) entry {
	rt := rateOf(v, ratings)
	props := map[string]any{
		"vens-rated":        rt.rated,
		"installed-version": v.InstalledVersion,
	}
	if v.FixedVersion != "" {
		props["fixed-version"] = v.FixedVersion
	}
	if path != "" {
		props["path"] = path
	}
	if rt.rated {
		props["owasp-severity"] = rt.band.String()
		props["owasp-score"] = roundScore(rt.score)
		if rt.vector != "" {
			props["owasp-vector"] = rt.vector
		}
		if rt.provenance != "" {
			props["owasp-impact-provenance"] = rt.provenance
		}
	} else if rt.scoreOnly {
		props["owasp-score"] = roundScore(rt.score)
	}
	// Kept on rated rows too: when this SARIF replaces the scanner's, it is
	// the only place a reader sees that vens moved the severity.
	props["scanner-severity"] = scannerSeverity(v)

	// GitLab reads result.rank before any severity on the rule, so each
	// result carries its own band rather than its rule's highest.
	rank := rt.band.rank()
	r := Result{
		RuleID:  ruleID,
		Level:   rt.band.level(),
		Message: Message{Text: message(v, rt)},
		Locations: []Location{{PhysicalLocation: PhysicalLocation{
			ArtifactLocation: ArtifactLocation{URI: uri},
			// Always line 1: a real line would change the finding's identity
			// each time the manifest moves.
			Region: Region{StartLine: 1},
		}}},
		PartialFingerprints: map[string]string{fingerprintKey: fingerprint(ruleID, uri)},
		Rank:                &rank,
		Properties:          props,
	}
	return entry{result: r, band: rt.band, rated: rt.rated, version: v.InstalledVersion}
}

func newRule(ruleID string, v trivytypes.DetectedVulnerability) *Rule {
	short := v.Title
	if short == "" {
		short = v.VulnerabilityID
	}
	r := &Rule{
		ID:               ruleID,
		ShortDescription: &Message{Text: short},
		HelpURI:          v.PrimaryURL,
		Properties:       RuleProperties{Tags: tags(v.VulnerabilityID)},
	}
	if d := truncate(v.Description, maxDescription); d != "" {
		r.FullDescription = &Message{Text: d}
	}
	return r
}

// message starts with the CVE, the package and the band, because GitHub uses
// the first sentence as the alert title.
func message(v trivytypes.DetectedVulnerability, rt rating) string {
	var sb strings.Builder
	sb.WriteString(v.VulnerabilityID)
	if pkg := packageRef(v); pkg != "" {
		sb.WriteString(" in " + pkg)
	}
	sev := scannerSeverity(v)
	if sev == "" {
		sev = "UNKNOWN"
	}
	switch {
	case rt.rated:
		fmt.Fprintf(&sb, ": OWASP %s, score %s/81, scanner severity %s.", rt.band, scoreText(rt.score), sev)
	case rt.scoreOnly:
		fmt.Fprintf(&sb, ": OWASP score %s/81 but no band in the VEX, scanner severity %s.", scoreText(rt.score), sev)
	default:
		fmt.Fprintf(&sb, ": not rated by vens, scanner severity %s.", sev)
	}
	if v.FixedVersion != "" {
		fmt.Fprintf(&sb, " Fixed in %s.", v.FixedVersion)
	} else {
		sb.WriteString(" No fixed version yet.")
	}
	if rt.rated && rt.vector != "" {
		fmt.Fprintf(&sb, " Vector %s.", rt.vector)
	}
	if rt.provenance == missingImpact {
		sb.WriteString(" Impact unknown: the CVE has no CVSS v3 vector, so the technical impacts were taken at their worst level.")
	}
	return sb.String()
}

func scoreText(s float64) string {
	return strconv.FormatFloat(roundScore(s), 'f', -1, 64)
}

// scannerSeverity keeps the deprecated Severity: VendorSeverity often lacks the
// value Trivy resolved, see pkg/scanner/trivy_scanner.go.
func scannerSeverity(v trivytypes.DetectedVulnerability) string {
	return v.Severity //nolint:staticcheck // SA1019, see above
}

func packageRef(v trivytypes.DetectedVulnerability) string {
	switch {
	case v.PkgName == "":
		return ""
	case v.InstalledVersion == "":
		return v.PkgName
	default:
		return v.PkgName + "@" + v.InstalledVersion
	}
}

func tags(vulnID string) []string {
	t := []string{"security", "vulnerability"}
	if strings.HasPrefix(strings.ToUpper(vulnID), "CVE-") {
		// GitLab files a finding tagged cve-YYYY-N as dependency scanning.
		t = append(t, strings.ToLower(vulnID))
	}
	return t
}

// locationURI is where the finding points: the package path when Trivy gives
// one; for an image's OS packages, whose target reads "alpine:3.21 (alpine
// 3.21.0)", the image name without tag or digest, as Trivy's own SARIF does;
// else the scanned target, such as a lockfile or a binary. A version in the
// path (a Python dist-info directory, a jar name) is written as *, so a bump
// that leaves the CVE open keeps the finding on GitHub and GitLab; path is then
// the real path, else "".
func locationURI(report *trivytypes.Report, res trivytypes.Result, v trivytypes.DetectedVulnerability) (uri, path string) {
	if res.Class == trivytypes.ClassOSPkg && report.ArtifactType == ftypes.TypeContainerImage && v.PkgPath == "" {
		if name := imageName(report.ArtifactName); name != "" {
			return escapePath(name), ""
		}
	}
	p := strings.TrimLeft(v.PkgPath, "/")
	if p == "" {
		p = res.Target
	}
	if p == "" {
		p = report.ArtifactName
	}
	shown := versionless(p, v.InstalledVersion)
	if shown == p {
		return escapePath(p), ""
	}
	return escapePath(shown), p
}

// versionless writes version as * in the deepest path segment that holds it
// between separators, as in wheel-0.45.1.dist-info or log4j-core-2.14.1.jar.
// Only that segment: app-1.0/lib/x-1.0.jar keeps the version of its directory.
func versionless(p, version string) string {
	if version == "" || !strings.Contains(p, version) {
		return p
	}
	re := regexp.MustCompile(`(^|[-_@])` + regexp.QuoteMeta(version) + `($|[-_.])`)
	segs := strings.Split(p, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if re.MatchString(segs[i]) {
			segs[i] = re.ReplaceAllString(segs[i], "${1}*${2}")
			break
		}
	}
	return strings.Join(segs, "/")
}

// imageName drops the digest and the tag of an image reference, so a new tag
// of the same image keeps the same location.
func imageName(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if colon := strings.LastIndex(ref, ":"); colon > strings.LastIndex(ref, "/") {
		ref = ref[:colon]
	}
	return ref
}

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		// * stands for a version and is valid in a URI path, so it stays as is.
		segs[i] = strings.NewReplacer(":", "%3A", "%2A", "*").Replace(url.PathEscape(s))
	}
	return strings.Join(segs, "/")
}

// fingerprint leaves out the installed version, so a version bump that fixes
// nothing keeps the alert and whatever the team decided about it.
func fingerprint(ruleID, uri string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + uri))
	return hex.EncodeToString(sum[:])
}

func roundScore(s float64) float64 {
	return math.Round(s*100) / 100
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n])) + "…"
}

// band orders the OWASP bands and the scanner severities on one scale.
type band int

const (
	bandUnknown band = iota
	bandInfo
	bandLow
	bandMedium
	bandHigh
	bandCritical
)

func parseBand(s string) band {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return bandCritical
	case "high":
		return bandHigh
	case "medium":
		return bandMedium
	case "low":
		return bandLow
	case "info", "note", "none":
		return bandInfo
	}
	return bandUnknown
}

func (b band) String() string {
	switch b {
	case bandCritical:
		return "critical"
	case bandHigh:
		return "high"
	case bandMedium:
		return "medium"
	case bandLow:
		return "low"
	case bandInfo:
		return "info"
	}
	return "unknown"
}

// securitySeverity is GitHub's security-severity: a fixed value inside
// GitHub's range for each band, never derived from the 0-81 score, which does
// not order the bands.
func (b band) securitySeverity() string {
	switch b {
	case bandCritical:
		return "9.5"
	case bandHigh:
		return "8.0"
	case bandMedium:
		return "5.5"
	case bandLow:
		return "2.0"
	}
	return ""
}

// rank is the band on GitLab's 0-100 scale: 95 critical, 80 high, 55 medium,
// 20 low, 0 info.
func (b band) rank() float64 {
	switch b {
	case bandCritical:
		return 95
	case bandHigh:
		return 80
	case bandMedium:
		return 55
	case bandLow:
		return 20
	}
	return 0
}

func (b band) level() string {
	switch b {
	case bandCritical, bandHigh:
		return "error"
	case bandMedium:
		return "warning"
	}
	return "note"
}

// The SARIF 2.1.0 subset vens writes.
type (
	Log struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []Run  `json:"runs"`
	}
	Run struct {
		Tool       Tool           `json:"tool"`
		Results    []Result       `json:"results"`
		Properties map[string]any `json:"properties,omitempty"`
	}
	Tool struct {
		Driver Driver `json:"driver"`
	}
	Driver struct {
		Name           string `json:"name"`
		Version        string `json:"version,omitempty"`
		InformationURI string `json:"informationUri"`
		Rules          []Rule `json:"rules"`
	}
	Rule struct {
		ID               string         `json:"id"`
		ShortDescription *Message       `json:"shortDescription,omitempty"`
		FullDescription  *Message       `json:"fullDescription,omitempty"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       RuleProperties `json:"properties"`
	}
	RuleProperties struct {
		SecuritySeverity string   `json:"security-severity,omitempty"`
		Tags             []string `json:"tags"`
	}
	Result struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             Message           `json:"message"`
		Locations           []Location        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Rank                *float64          `json:"rank,omitempty"`
		Properties          map[string]any    `json:"properties,omitempty"`
	}
	Message struct {
		Text string `json:"text"`
	}
	Location struct {
		PhysicalLocation PhysicalLocation `json:"physicalLocation"`
	}
	PhysicalLocation struct {
		ArtifactLocation ArtifactLocation `json:"artifactLocation"`
		Region           Region           `json:"region"`
	}
	ArtifactLocation struct {
		URI string `json:"uri"`
	}
	Region struct {
		StartLine int `json:"startLine"`
	}
)
