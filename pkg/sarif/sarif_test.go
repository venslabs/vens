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

package sarif

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	trivytypes "github.com/aquasecurity/trivy/pkg/types"

	"github.com/venslabs/vens/pkg/vexenricher"
)

var update = flag.Bool("update", false, "rewrite the golden SARIF files")

const (
	quickstartReport = "../../examples/quickstart/reports/python-slim.trivy.json"
	quickstartVEX    = "../../examples/quickstart/output_vex.cdx.json"
	schemaFile       = "testdata/sarif-schema-2.1.0.json"
	schemaID         = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

// render runs the same path as `vens enrich --output-format sarif`.
func render(t *testing.T, reportData, vexData []byte) []byte {
	t.Helper()
	enricher, err := vexenricher.New(vexData)
	require.NoError(t, err)
	report, err := enricher.EnrichReport(context.Background(), reportData)
	require.NoError(t, err)
	var buf bytes.Buffer
	opts := Options{ToolVersion: "v0.0.0-test", VEXBOMLink: enricher.BOMLink()}
	require.NoError(t, Render(&buf, report, enricher, opts))
	return buf.Bytes()
}

func decode(t *testing.T, out []byte) Log {
	t.Helper()
	var log Log
	require.NoError(t, json.Unmarshal(out, &log))
	require.Len(t, log.Runs, 1)
	return log
}

func validateSchema(t *testing.T, out []byte) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFile(t, schemaFile)))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource(schemaID, doc))
	sch, err := c.Compile(schemaID)
	require.NoError(t, err)
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(out))
	require.NoError(t, err)
	require.NoError(t, sch.Validate(inst))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

func TestRender_Quickstart(t *testing.T) {
	out := render(t, readFile(t, quickstartReport), readFile(t, quickstartVEX))

	golden := filepath.Join("testdata", "quickstart.sarif.json")
	if *update {
		require.NoError(t, os.WriteFile(golden, out, 0o644))
	}
	// A Windows checkout turns the golden's LF into CRLF.
	want := strings.ReplaceAll(string(readFile(t, golden)), "\r\n", "\n")
	assert.Equal(t, want, string(out), "run go test ./pkg/sarif -update after a deliberate change")

	validateSchema(t, out)

	run := decode(t, out).Runs[0]
	require.Len(t, run.Results, 107, "one result per vulnerability row of the report")
	seen := map[string]bool{}
	for i, r := range run.Results {
		key := r.RuleID + " " + r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		assert.False(t, seen[key], "two results share a rule and a location: %s", key)
		seen[key] = true
		assert.Equal(t, r.RuleID, run.Tool.Driver.Rules[r.RuleIndex].ID, "result %d points at the wrong rule", i)
	}
}

func TestRender_SameInputSameBytes(t *testing.T) {
	report, vex := readFile(t, quickstartReport), readFile(t, quickstartVEX)
	assert.Equal(t, render(t, report, vex), render(t, report, vex))
}

// A new rating must not change which alert a finding is: GitHub would close
// the old alerts, open new ones and lose what the team dismissed.
func TestRender_RerateKeepsIdentity(t *testing.T) {
	reportData, vexData := readFile(t, quickstartReport), readFile(t, quickstartVEX)

	var vex map[string]any
	require.NoError(t, json.Unmarshal(vexData, &vex))
	for _, v := range vex["vulnerabilities"].([]any) {
		for _, r := range v.(map[string]any)["ratings"].([]any) {
			rating := r.(map[string]any)
			rating["severity"] = "low"
			rating["score"] = 3.0
		}
	}
	rerated, err := json.Marshal(vex)
	require.NoError(t, err)

	identity := func(out []byte) map[string]string {
		ids := map[string]string{}
		for _, r := range decode(t, out).Runs[0].Results {
			ids[r.RuleID+" "+r.Locations[0].PhysicalLocation.ArtifactLocation.URI] = r.PartialFingerprints[fingerprintKey]
		}
		return ids
	}
	before, after := render(t, reportData, vexData), render(t, reportData, rerated)
	assert.Equal(t, identity(before), identity(after))
	assert.NotEqual(t, before, after, "the new bands must still show")
}

const twoRowReport = `{
  "SchemaVersion": 2,
  "ArtifactName": "ghcr.io/acme/api:1.4.2@sha256:abc",
  "ArtifactType": "container_image",
  "Results": [{
    "Target": "ghcr.io/acme/api:1.4.2 (debian 13.3)",
    "Class": "os-pkgs",
    "Type": "debian",
    "Vulnerabilities": [
      {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.13", "FixedVersion": "3.0.14", "Severity": "MEDIUM", "Title": "openssl: a flaw"},
      {"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.3", "Severity": "HIGH"}
    ]
  }]
}`

const oneRatingVEX = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555", "version": 2,
  "vulnerabilities": [{
    "id": "CVE-2024-0001",
    "ratings": [{"method": "OWASP", "score": 21.5, "severity": "info", "vector": "SL:1/M:1/O:1/S:1/ED:1/EE:1/A:1/ID:1/LC:1/LI:1/LAV:1/LAC:1/FD:1/RD:1/NC:1/PV:1"}],
    "properties": [{"name": "vens:impact-provenance", "value": "missing-cvss-v3-fallback"}]
  }]
}`

func TestRender_RatedAndUnratedRows(t *testing.T) {
	out := render(t, []byte(twoRowReport), []byte(oneRatingVEX))
	validateSchema(t, out)
	run := decode(t, out).Runs[0]
	require.Len(t, run.Results, 2)

	byRule := map[string]Result{}
	for _, r := range run.Results {
		byRule[r.RuleID] = r
	}
	// The unrated zlib row keeps the scanner's HIGH, so it sorts first.
	assert.Equal(t, "CVE-2024-0002/zlib", run.Results[0].RuleID)

	rated := byRule["CVE-2024-0001/openssl"]
	assert.Equal(t, "note", rated.Level)
	require.NotNil(t, rated.Rank)
	assert.Equal(t, 0.0, *rated.Rank)
	assert.Equal(t, true, rated.Properties["vens-rated"])
	assert.Equal(t, "MEDIUM", rated.Properties["scanner-severity"])
	assert.Equal(t, "ghcr.io/acme/api", rated.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, 1, rated.Locations[0].PhysicalLocation.Region.StartLine)
	assert.True(t, strings.HasPrefix(rated.Message.Text, "CVE-2024-0001 in openssl@3.0.13: OWASP info, score 21.5/81, scanner severity MEDIUM. Fixed in 3.0.14."), rated.Message.Text)
	assert.Contains(t, rated.Message.Text, "Impact unknown")

	unrated := byRule["CVE-2024-0002/zlib"]
	assert.Equal(t, "error", unrated.Level)
	require.NotNil(t, unrated.Rank)
	assert.Equal(t, 80.0, *unrated.Rank, "GitLab reads the result's own band")
	assert.Equal(t, false, unrated.Properties["vens-rated"])
	assert.Equal(t, "CVE-2024-0002 in zlib@1.3: not rated by vens, scanner severity HIGH. No fixed version yet.", unrated.Message.Text)

	rules := map[string]Rule{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = r
	}
	assert.Empty(t, rules["CVE-2024-0001/openssl"].Properties.SecuritySeverity, "info has no GitHub security severity")
	assert.Equal(t, "8.0", rules["CVE-2024-0002/zlib"].Properties.SecuritySeverity)
	assert.Contains(t, rules["CVE-2024-0002/zlib"].Properties.Tags, "cve-2024-0002")

	assert.Equal(t, "urn:cdx:11111111-2222-3333-4444-555555555555/2", run.Properties["vens-vex"])
	assert.EqualValues(t, 1, run.Properties["vens-rated"])
	assert.EqualValues(t, 1, run.Properties["vens-unrated"])
}

// Two versions of one package in one lockfile share the rule and the location:
// one result, the more severe, naming both versions.
func TestRender_MergesSameRuleAndLocation(t *testing.T) {
	report := `{
  "SchemaVersion": 2,
  "ArtifactName": "ghcr.io/acme/web:2.0",
  "ArtifactType": "container_image",
  "Results": [{
    "Target": "app/package-lock.json",
    "Class": "lang-pkgs",
    "Type": "npm",
    "Vulnerabilities": [
      {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.11", "FixedVersion": "4.17.21", "Severity": "LOW"},
      {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21", "Severity": "HIGH"}
    ]
  }]
}`
	out := render(t, []byte(report), []byte(oneRatingVEX))
	validateSchema(t, out)
	run := decode(t, out).Runs[0]
	require.Len(t, run.Results, 1)

	r := run.Results[0]
	assert.Equal(t, "app/package-lock.json", r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "a lockfile in an image keeps its own location")
	assert.Equal(t, "error", r.Level)
	assert.Equal(t, "4.17.20", r.Properties["installed-version"])
	assert.Equal(t, []any{"4.17.11"}, r.Properties["other-installed-versions"])
	assert.True(t, strings.HasSuffix(r.Message.Text, " Also installed: 4.17.11."), r.Message.Text)
	assert.EqualValues(t, 1, run.Properties["vens-unrated"])
}

// A VEX rating with a score but no severity is not "not rated by vens": the
// message gives the score and says the scanner's severity stands in.
func TestRender_ScoreWithoutBand(t *testing.T) {
	vex := `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "vulnerabilities": [{"id": "CVE-2024-0002", "ratings": [{"method": "OWASP", "score": 40.5}]}]
}`
	out := render(t, []byte(twoRowReport), []byte(vex))
	run := decode(t, out).Runs[0]
	var zlib Result
	for _, r := range run.Results {
		if r.RuleID == "CVE-2024-0002/zlib" {
			zlib = r
		}
	}
	assert.Equal(t, "CVE-2024-0002 in zlib@1.3: OWASP score 40.5/81 but no band in the VEX, scanner severity HIGH. No fixed version yet.", zlib.Message.Text)
	assert.Equal(t, false, zlib.Properties["vens-rated"])
	assert.EqualValues(t, 40.5, zlib.Properties["owasp-score"])
	assert.Equal(t, "error", zlib.Level)
}

// A version in a package path (a Python dist-info directory) must not change
// the alert when a bump leaves the CVE open.
func TestRender_VersionedPathKeepsFingerprint(t *testing.T) {
	report := func(version string) []byte {
		return []byte(`{"SchemaVersion": 2, "ArtifactName": "python:3.11", "ArtifactType": "container_image",
  "Results": [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "wheel", "InstalledVersion": "` + version + `",
     "PkgPath": "usr/local/lib/python3.11/site-packages/wheel-` + version + `.dist-info/METADATA", "Severity": "HIGH"}]}]}`)
	}
	before := decode(t, render(t, report("0.45.1"), []byte(oneRatingVEX))).Runs[0].Results[0]
	after := decode(t, render(t, report("0.46.0"), []byte(oneRatingVEX))).Runs[0].Results[0]
	assert.Equal(t, "usr/local/lib/python3.11/site-packages/wheel-*.dist-info/METADATA", after.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, before.Locations[0].PhysicalLocation.ArtifactLocation.URI, after.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, before.PartialFingerprints[fingerprintKey], after.PartialFingerprints[fingerprintKey])
	assert.Equal(t, "usr/local/lib/python3.11/site-packages/wheel-0.46.0.dist-info/METADATA", after.Properties["path"])
}

func TestRender_EmptyReportKeepsEmptyArrays(t *testing.T) {
	// An empty run is what closes the alerts of a fixed image.
	out := render(t, []byte(`{"SchemaVersion": 2, "ArtifactName": "alpine:3.21"}`), []byte(oneRatingVEX))
	validateSchema(t, out)
	assert.Contains(t, string(out), `"results": []`)
	assert.Contains(t, string(out), `"rules": []`)
}

func TestSecuritySeverityPerBand(t *testing.T) {
	tests := []struct {
		band     band
		severity string
		level    string
		rank     float64
	}{
		{bandCritical, "9.5", "error", 95},
		{bandHigh, "8.0", "error", 80},
		{bandMedium, "5.5", "warning", 55},
		{bandLow, "2.0", "note", 20},
		{bandInfo, "", "note", 0},
		{bandUnknown, "", "note", 0},
	}
	for _, tt := range tests {
		t.Run(tt.band.String(), func(t *testing.T) {
			assert.Equal(t, tt.severity, tt.band.securitySeverity())
			assert.Equal(t, tt.level, tt.band.level())
			assert.Equal(t, tt.rank, tt.band.rank())
		})
	}
}

func TestLocationURI(t *testing.T) {
	image := &trivytypes.Report{ArtifactName: "registry.example:5000/team/app:2.1@sha256:deadbeef", ArtifactType: "container_image"}
	fs := &trivytypes.Report{ArtifactName: ".", ArtifactType: "filesystem"}
	tests := []struct {
		name     string
		report   *trivytypes.Report
		class    trivytypes.ResultClass
		target   string
		path     string
		version  string
		want     string
		wantPath string
	}{
		{"image OS package", image, trivytypes.ClassOSPkg, "app (debian 13.3)", "", "3.0.13", "registry.example%3A5000/team/app", ""},
		{"image lockfile keeps its target", image, trivytypes.ClassLangPkg, "app/package-lock.json", "", "4.17.20", "app/package-lock.json", ""},
		{"image package path", image, trivytypes.ClassLangPkg, "Python", "/usr/lib/python3/dist-packages/x.dist-info/METADATA", "1.0", "usr/lib/python3/dist-packages/x.dist-info/METADATA", ""},
		{"versioned dist-info", image, trivytypes.ClassLangPkg, "Python", "usr/lib/python3.11/site-packages/wheel-0.45.1.dist-info/METADATA", "0.45.1", "usr/lib/python3.11/site-packages/wheel-*.dist-info/METADATA", "usr/lib/python3.11/site-packages/wheel-0.45.1.dist-info/METADATA"},
		{"versioned jar", image, trivytypes.ClassLangPkg, "Java", "app/lib/log4j-core-2.14.1.jar", "2.14.1", "app/lib/log4j-core-*.jar", "app/lib/log4j-core-2.14.1.jar"},
		{"directory keeps its version", image, trivytypes.ClassLangPkg, "Java", "app-1.0/lib/x-1.0.jar", "1.0", "app-1.0/lib/x-*.jar", "app-1.0/lib/x-1.0.jar"},
		{"versioned target", fs, trivytypes.ClassLangPkg, "lib/x-1.jar", "", "1", "lib/x-*.jar", "lib/x-1.jar"},
		{"no installed version", fs, trivytypes.ClassLangPkg, "lib/x-1.jar", "", "", "lib/x-1.jar", ""},
		{"filesystem manifest", fs, trivytypes.ClassLangPkg, "services/api/go.mod", "", "v1.2.3", "services/api/go.mod", ""},
		{"target with spaces", fs, trivytypes.ClassLangPkg, "my app/requirements.txt", "", "1.0", "my%20app/requirements.txt", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, path := locationURI(tt.report, trivytypes.Result{Target: tt.target, Class: tt.class}, trivytypes.DetectedVulnerability{PkgPath: tt.path, InstalledVersion: tt.version})
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantPath, path)
		})
	}
}
