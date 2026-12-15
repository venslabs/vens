# Quickstart

Scan an image with Trivy, describe the service, and get a CycloneDX VEX that rates each CVE with OWASP Risk Rating.

---

## Prerequisites

- `vens`, from [Installation](installation.md). As a Trivy plugin, it runs as `trivy vens`.
- `trivy`, from [trivy.dev](https://trivy.dev).
- A model. These commands use OpenAI, the default:

```bash
export OPENAI_API_KEY="sk-..."
export OPENAI_MODEL="gpt-5.4-mini"
```

For another provider, set its variables and pass `--llm anthropic`, `--llm googleai` or `--llm ollama`: see [Configure an LLM provider](installation.md#configure-an-llm-provider).

---

## Step 1 — Scan an image with Trivy

```bash
trivy image python:3.11-slim --format json --output report.json
```

Counts change with the image and the database; the repository's `examples/quickstart/reports/python-slim.trivy.json` is a fixed report, with 107 findings over 45 vulnerability ids. For Grype, see [With Grype](../reference/generate.md#with-grype).

---

## Step 2 — Describe your system

Create `config.yaml`:

```yaml
schema_version: 2

project:
  name: "my-python-api"
  description: "Customer-facing Python API handling user data"

context:
  exposure: "internet"          # internal | private | internet
  data_sensitivity: "high"      # low | medium | high | critical
  business_criticality: "high"  # low | medium | high | critical
  compliance_requirements:
    - "GDPR"
  listener: "present"           # present | absent | unknown
  data_subjects: "thousands"    # none | one_individual | hundreds | thousands | millions
  detection:                    # not_logged | logged | logged_and_reviewed
    network: "logged"
    host: "not_logged"
    application: "logged"
  traceability: "per_request"   # none | per_request | per_individual
  controls:
    waf: true
```

Write what is true of your service today: the ratings follow it. Leave out `data_subjects`, `detection` or `traceability` and vens warns and uses a fallback. [Describe your context](../guides/configuration.md) covers each field; [`vens init`](../reference/init.md) writes the file from your answers.

---

## Step 3 — Generate the VEX

`--sbom-serial-number` is required: the `serialNumber` of the CycloneDX SBOM paired with the scan (`jq -r .serialNumber sbom.cdx.json`). Make one up for a first run:

```bash
SBOM_UUID="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"

vens generate \
  --config-file config.yaml \
  --sbom-serial-number "$SBOM_UUID" \
  report.json \
  output.vex.json
```

Time and cost grow with the number of distinct CVEs. The last log line, `Scoring run finished`, counts the calls and any fallback used: see [The run summary](../reference/generate.md#the-run-summary).

---

## Step 4 — Read the result

`output.vex.json` is CycloneDX 1.6 (`--cyclonedx-spec-version 1.7` for 1.7). One entry, from a `--llm mock` run that shows the format only:

```json
{
  "id": "CVE-XXXX-YYYY",
  "ratings": [
    {
      "method": "OWASP",
      "score": 35.0625,
      "severity": "high",
      "vector": "SL:9/M:4/O:9/S:9/ED:9/EE:9/A:9/ID:8/LC:2/LI:3/LAV:1/LAC:9/FD:3/RD:4/NC:7/PV:3"
    }
  ],
  "properties": [
    { "name": "vens:impact-provenance", "value": "cvss-v3" },
    { "name": "vens:impact-basis", "value": "business" }
  ]
}
```

- `severity`: `low` to `critical`, from OWASP's matrix of the likelihood and the impact.
- `score`: likelihood × impact, 0 to 81, to sort within a severity.
- `vector`: the 16 factor levels both come from ([How vens rates a CVE](../concepts/cvss-vs-owasp.md#how-vens-rates-a-cve)).
- `vens:impact-provenance`: `missing-cvss-v3-fallback` when the CVE has no usable CVSS v3 vector, so its impact is a worst case.
- `vens:impact-basis`: `business` when the file declares `data_subjects`, `technical` otherwise.

The model's answers and reasoning are not in the VEX. `--attest` writes a record of the run beside it, `--debug-dir` every prompt and reply ([`--debug-dir`](../reference/generate.md#-debug-dir-path)).

---

## Step 5 — Sort by severity, then score

Rank the findings with an assessed impact:

```bash
jq '[.vulnerabilities[]
     | select(any(.properties[]?; .name == "vens:impact-provenance" and .value == "cvss-v3"))
     | {id, severity: .ratings[0].severity, score: .ratings[0].score}]
    | sort_by({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[.severity], -.score, .id)
    | .[0:10]' output.vex.json
```

List the fallback ones apart and triage them by hand: their severity is a worst case, not a rank.

```bash
jq '[.vulnerabilities[]
     | select(any(.properties[]?; .name == "vens:impact-provenance" and .value == "missing-cvss-v3-fallback"))
     | .id]' output.vex.json
```

The ranking is an input to your review, not a verdict: vens does not check reachability, and its published evaluation reads "requirements not met" ([vens-kpi, campaign 3](https://github.com/venslabs/vens-kpi/tree/main/campaigns/v0.7.0-c3)). See [Limitations](../concepts/limitations.md).

---

## Next steps

- **[Prioritize a CVE backlog](../guides/prioritize-cves.md)**: use the ratings in your tools.
- **[Describe your context](../guides/configuration.md)**: what to declare.
- **[GitHub Actions](../guides/github-actions.md)**: run it in CI.
- **[Troubleshooting](../troubleshooting.md)**: when a run fails.
