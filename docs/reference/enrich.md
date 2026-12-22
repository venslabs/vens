# `vens enrich`

**Who this is for:** Trivy users who already have a Vens-generated VEX file and want to fold the contextual ratings back into a Trivy report.
**By the end of this page:** you know exactly what `vens enrich` consumes, what it emits, and when to use it.

---

## Synopsis

```
vens enrich --vex VEX_FILE [--output PATH] REPORT_FILE
```

`vens enrich` takes a Trivy JSON report and annotates every vulnerability the VEX document scored, adding `Custom.owasp_score`, `Custom.owasp_severity`, `Custom.owasp_vector` and, when the VEX vulnerability carries the `vens:impact-provenance` property, `Custom.owasp_impact_provenance` with its value (`cvss-v3` or `missing-cvss-v3-fallback`), and when it carries `vens:impact-basis`, `Custom.owasp_impact_basis` with its value (`technical` or `business`, the impact the severity and the score are read on), and when the VEX's metadata carries `vens:rating-policy`, `Custom.owasp_rating_policy` with its value (`2`, the version of the rules the ratings follow); see **[The VEX document](generate.md#the-vex-document)**. Matching is on the vulnerability ID alone, and only ratings whose method is OWASP are read. Trivy's own `Severity` and CVSS fields stay as they are, and nothing else in the report changes.

!!! note "From v0.6.0"
    `owasp_severity` is written from v0.6.0 on. v0.5.0 and earlier don't emit it.

```json
{
  "VulnerabilityID": "CVE-XXXX-YYYY",
  "Severity": "HIGH",
  "Custom": {
    "owasp_impact_basis": "technical",
    "owasp_impact_provenance": "cvss-v3",
    "owasp_rating_policy": "2",
    "owasp_score": 39.1875,
    "owasp_severity": "high",
    "owasp_vector": "SL:9/M:4/O:9/S:9/ED:9/EE:9/A:9/ID:8/LC:2/LI:7/LAV:1/LAC:9/FD:7/RD:5/NC:7/PV:3"
  }
}
```

`Severity` still holds Trivy's value. Gate on `Custom.owasp_severity`, and sort by band rank then `Custom.owasp_score` — sorting on the band sorts strings alphabetically, so order the bands yourself and break ties by the score, likelihood × impact on a 0–81 scale. The band comes from OWASP's matrix, not from the score, so a `high` can score below a `medium`. To recompute the band or the score from `Custom.owasp_vector`, take the impact `Custom.owasp_impact_basis` names: the vector alone does not say which. Keep the rows whose `Custom.owasp_impact_provenance` is `missing-cvss-v3-fallback` in a separate "impact unknown" list, with no order across the two lists: see **[Get your top 10](../guides/prioritize-cves.md#step-4-get-your-top-10)**. If a CVE appears more than once in the VEX, the last OWASP rating wins.

Use it when your downstream tooling reads Trivy JSON directly and does not know how to parse a separate CycloneDX VEX.

---

## Arguments

| Argument | Description |
|---|---|
| `REPORT_FILE` | Path to a Trivy JSON report (positional, required). A Grype report, or any other JSON, is refused with an error. |

---

## Flags

### `--vex <path>` (required)

Path to a CycloneDX VEX document produced by [`vens generate`](generate.md).

### `--output <path>`

Path to write the enriched report. Default: stdout.

### `--output-format <format>`

`trivy` (default) writes the Trivy report with the ratings added. `sarif` writes SARIF 2.1.0 for GitHub code scanning and GitLab; see **[SARIF output](#sarif-output)**.

---

## Examples

### Write the enriched report to a file

```bash
export OPENAI_API_KEY=sk-...

SBOM_UUID="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"

trivy image nginx:1.25 --format json --output report.json
vens generate --config-file vens.yaml --sbom-serial-number "$SBOM_UUID" report.json vex.json
vens enrich --vex vex.json --output enriched-report.json report.json
```

Only `vens generate` calls the LLM. `vens enrich` is a local file transform and needs no credentials.

The `enriched-report.json` is still a valid Trivy JSON report, so you can feed it to any tool that understands Trivy output.

### Pipe to another tool

```bash
vens enrich --vex vex.json report.json \
  | jq '.Results[]?.Vulnerabilities[]? | {VulnerabilityID, Severity, owasp_severity: .Custom.owasp_severity, owasp_score: .Custom.owasp_score}'
```

`Severity` is Trivy's own rating, unchanged. `owasp_severity` is the contextual severity band; `owasp_score` is the raw score on the 0 to 81 scale. A CVE the VEX did not score comes back with both as `null`.

---

## SARIF output

`--output-format sarif` turns the same report and VEX into SARIF, with no LLM call:

```bash
vens enrich --vex vex.json --output-format sarif --output vens.sarif report.json
```

Upload `vens.sarif` in place of Trivy's vulnerability SARIF, never both: two uploads give every CVE twice. vens only writes vulnerabilities, so if your Trivy scan also looks for secrets, misconfigurations or licenses, keep a Trivy SARIF for those (`--scanners secret,misconfig,license`) under its own category. In GitHub Actions:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: vens.sarif
    category: vens
```

Several images in one repository: give each upload its own category (`vens-api`, `vens-worker`), or each upload replaces the alerts of the one before.

What it contains:

- One result per CVE, package and location, under a rule named after the CVE and the package (`CVE-2024-1234/openssl`). Rows that share all three, such as two versions of one package in a lockfile, become one result at the higher severity, and its message names the other versions.
- GitHub's security severity comes from the OWASP band, at a fixed value per band (critical 9.5, high 8.0, medium 5.5, low 2.0), never from the 0–81 score. An info band is a note. GitLab reads each result's own band, written as `rank` (critical 95, high 80, medium 55, low 20, info 0).
- The message gives the CVE, the package and its version, the band, the score, the fixed version and the vector.
- A row the VEX does not rate stays in with the scanner's severity, and its message says it is not rated by vens, so this SARIF can replace the scanner's. A rating with a score but no band also keeps the scanner's severity, and the message gives the score.
- The location is the package path when Trivy gives one, the image name without tag or digest for an image's OS packages, else the scanned file (a lockfile, a binary), always at line 1. A version in that path (a Python `dist-info` directory, a jar name) is written as `*`, and the real path is in the result's `path` property. The fingerprint uses the rule and this location, never the band or the score: a new rating or a version bump that fixes nothing keeps the same alert on GitHub and the same finding on GitLab.

---

## Getting the score into Trivy JSON

Trivy has no field for an OWASP rating, and its `--vex` flag only consumes VEX statuses (`analysis.state`), which Vens never emits. Pointing `trivy --vex` at a Vens VEX has no visible effect.

`vens enrich` is the way to carry the score into a Trivy report. The VEX itself is for consumers that read ratings, such as Dependency-Track or DefectDojo.

---

## See also

- **[`vens generate`](generate.md)** — produces the VEX document consumed here.
- **[Prioritize a CVE backlog](../guides/prioritize-cves.md)** — end-to-end workflow.
