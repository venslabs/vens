# What is a VEX file?

**Who this is for:** anyone seeing the term "VEX" for the first time.

---

## VEX in one sentence

**VEX (Vulnerability Exploitability eXchange)** is a machine-readable statement about the known vulnerabilities of a piece of software: whether each one affects it, and in CycloneDX also how severe it is.

A scanner tells you _"this image contains CVE-X"_. A VEX tells you what CVE-X means for one product or deployment.

---

## Why VEX exists

Whether a CVE matters depends on how the software is built, run and used. VEX lets whoever did that analysis share it in a standard form, once.

---

## What does Vens put in a VEX?

A **CycloneDX 1.6 VEX** (`--cyclonedx-spec-version 1.7` opts up). Each vulnerability has its `id`, its `source`, the BOM-Link refs of the affected components in `affects[]`, and one rating: `method` `OWASP`, the `severity` from OWASP's matrix, a `score` from 0 to 81 to sort within a severity, and the 16 levels in `vector`. Two properties, `vens:impact-basis` and `vens:impact-provenance`, say how it was read.

vens writes no `analysis` block: no status such as `not_affected`, no justification. The model's reasoning is in the `--attest` claims and the `--debug-dir` output.

---

## Who consumes a VEX file?

Not Trivy's or Grype's `--vex`. Those options read statuses: they hide the findings a VEX marks not affected or fixed. A vens VEX has no status, so they cannot use its ratings. Grype reads OpenVEX and CSAF, not CycloneDX; Trivy reads a CycloneDX VEX only when it scans a CycloneDX SBOM.

What reads the ratings:

- **[`vens enrich`](../reference/enrich.md)** copies each rating into a Trivy JSON report, under `Custom`.
- **A CI gate** on `ratings[].severity`, as in the **[GitHub Actions guide](../guides/github-actions.md)**.
- **[Dependency-Track 5.1+](../guides/dependency-track.md)** shows the OWASP vector and score on each matching finding.
- **[DefectDojo](../guides/defectdojo.md)** imports it as findings with the vens severity.
- **Your own scripts**: `jq` on `ratings[].severity`, then `ratings[].score`.

---

## See also

- **[CVSS vs OWASP contextual scoring](cvss-vs-owasp.md)**: why the rating differs from CVSS.
- **[CycloneDX VEX specification](https://cyclonedx.org/capabilities/vex/)**: the full format.
