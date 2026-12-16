# Prioritize a CVE backlog

This page starts from a VEX that `vens generate` wrote, as in the [Quickstart](../getting-started/quickstart.md), and turns it into a review order and into data your tools read.

---

## The problem

A CVE's base score is the same wherever the component runs: it says nothing about who can reach your service, the data it holds or the controls in front of it. vens rates each CVE against what your `config.yaml` declares about these.

---

## Step 1 — Scan

Scan the image with Trivy or Grype: see [Quickstart, step 1](../getting-started/quickstart.md#step-1-scan-an-image-with-trivy).

## Step 2 — Describe your system once

Write one `config.yaml` per service, version it with the service and reuse it on every scan: see [Describe your context](configuration.md).

## Step 3 — Generate the VEX

Run `vens generate` with the `serialNumber` of the SBOM paired with the scan: see [Quickstart, step 3](../getting-started/quickstart.md#step-3-generate-the-vex).

---

## Step 4 — Get your top 10

Each vulnerability carries one `vens:impact-provenance` property: `cvss-v3` when its losses of confidentiality, integrity and availability come from the CVE's CVSS v3 vectors, `missing-cvss-v3-fallback` when the CVE has no usable v3 vector and vens set all three to 9 (counted as `cvss_v3_missing`; `--strict` refuses it). Split on it first:

```bash
jq '[.vulnerabilities[] | {
       id,
       impact: ([.properties[]? | select(.name == "vens:impact-provenance") | .value] | if length == 1 and (.[0] == "cvss-v3" or .[0] == "missing-cvss-v3-fallback") then .[0] else error("not exactly one valid vens:impact-provenance") end),
       score: .ratings[0].score,
       severity: .ratings[0].severity,
       vector: .ratings[0].vector
     }]
    | {
        assessed: [.[] | select(.impact == "cvss-v3")]
          | sort_by({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[.severity], -.score, .id)
          | .[0:10],
        impact_unknown: [.[] | select(.impact == "missing-cvss-v3-fallback")] | sort_by(.id)
      }' output.vex.json
```

A VEX from vens v0.6 or earlier carries no marker: the filter fails on it rather than drop a finding.

Keep the two lists apart, with no order across them:

- **Impact assessed** (`cvss-v3`): by severity, then score, then id. The severity comes from OWASP's matrix, not from the score, so a `high` can score below a `medium`. Equal severity and score mean equal urgency; the id only orders the display. A maximum impact read from the CVE's own vectors stays in this list.
- **Impact unknown, manual triage** (`missing-cvss-v3-fallback`): the severity is a worst case, not evidence. A fallback `critical` says the impact is unknown, not that it outranks an assessed finding. These findings keep their ratings, and count in gates and totals.

The other property, `vens:impact-basis`, says whether the severity and score are read on the business or the technical impact, and what a fallback does to each: see [The VEX document](../reference/generate.md#the-vex-document).

**Review the assessed list from the top.** The rating is an input to that review, not a verdict: vens runs no reachability check, and its published evaluation reads "requirements not met" ([vens-kpi, campaign 3](https://github.com/venslabs/vens-kpi/tree/main/campaigns/v0.7.0-c3); see [Limitations](../concepts/limitations.md)). A CVE in the low band still needs a look before you defer it. The reasoning behind each rating is not in the VEX: `--attest` and `--debug-dir` keep it.

---

## Step 5 — Feed the scores back to your tools

Scanner `--vex` flags are not a route for these ratings: vens writes no `analysis.state`, such as `not_affected`, so there is nothing to suppress. `trivy image --vex` refuses a CycloneDX VEX outright (`CycloneDX VEX can be used with CycloneDX SBOM`); `trivy sbom --vex`, on the paired SBOM, reads it and changes nothing, and `--show-suppressed` lists nothing. Grype does not read CycloneDX VEX. Two routes work:

**Trivy JSON.** `vens enrich` copies each OWASP score, severity and vector onto the matching vulnerability, under `Custom`:

```bash
vens enrich --vex output.vex.json --output enriched-report.json report.json

jq '.Results[]?.Vulnerabilities[]? | {VulnerabilityID, Severity, owasp_severity: .Custom.owasp_severity, owasp_score: .Custom.owasp_score}' enriched-report.json
```

`Severity` and the CVSS block stay as Trivy wrote them: read `Custom.owasp_severity` downstream (written from v0.6.0 on). See [`vens enrich`](../reference/enrich.md).

**Dependency-Track 5.1+.** It shows the OWASP vector and score on each finding, but keeps the finding's own severity and ignores the `vens:*` properties, so it cannot keep the two lists apart. See [Send the scores to Dependency-Track](dependency-track.md).

**DefectDojo.** It imports the VEX as findings and keeps the vens severity only, without the vector or the score. See [Import the VEX into DefectDojo](defectdojo.md).

To hide CVEs below a contextual threshold, filter the VEX with `jq`, or drop them in your dashboard.

---

## Put it in CI

To fail a build on the vens severity, see [GitHub Actions](github-actions.md). The manual recipe that was here moved to [Without the action](github-actions.md#without-the-action).

---

## Next

- Refine your context file: **[Describe your context](configuration.md)**
- Understand the scores: **[CVSS vs OWASP contextual](../concepts/cvss-vs-owasp.md)**
