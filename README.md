[![GitHub Release][release-img]][release]
[![CI][ci-img]][ci]
[![Go Report Card][go-report-img]][go-report]
[![License: Apache-2.0][license-img]][license]
[![GitHub Downloads][github-downloads-img]][release]
[![Documentation][docs-img]][docs]

# vens — Rate each CVE by the context you declare

vens re-rates the CVEs Trivy or Grype finds against the system you describe, with [OWASP Risk Rating](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology). It writes the ratings to a [CycloneDX VEX](https://cyclonedx.org/capabilities/vex/) file that a CI gate can fail the build on, [Dependency-Track 5.1+](https://venslabs.github.io/vens/guides/dependency-track/) copies onto matching findings, and [DefectDojo](https://venslabs.github.io/vens/guides/defectdojo/) imports as findings with the vens severity.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/vens-logic-dark.png">
    <img src="docs/assets/vens-logic.png" alt="vens reads a Trivy or Grype scan report and your config.yaml. An LLM picks fixed answers on up to 7 of the 16 OWASP factors, vens computes the severity in code and writes a CycloneDX VEX, one OWASP rating per CVE, that a CI gate, Dependency-Track and DefectDojo read, plus an optional CDXA audit trail" width="820">
  </picture>
</p>

## Why vens?

The same CVE in two systems:

| System | CVSS base | vens (OWASP) |
|---|---|---|
| Internal dashboard | 7.5 HIGH | **medium** · 19.2 |
| Public checkout, GDPR | 7.5 HIGH | **high** · 32.9 |

*Illustration, not a recorded run: one CVE, two `config.yaml` files. Both ratings are [worked out on the CVSS vs OWASP page](https://venslabs.github.io/vens/concepts/cvss-vs-owasp/#a-concrete-example).*

## Installation

```bash
go install github.com/venslabs/vens/cmd/vens@latest
# or as a Trivy plugin, run as "trivy vens"
trivy plugin install github.com/venslabs/vens
```

In GitHub Actions, use [vens-action](https://github.com/marketplace/actions/vens-action): see the [GitHub Actions guide](https://venslabs.github.io/vens/guides/github-actions/).
In GitLab CI, use the [vens component](https://gitlab.com/explore/catalog/venslabs/vens-component): see the [GitLab CI guide](https://venslabs.github.io/vens/guides/gitlab-ci/).

## Quick Example

Describe your system in `config.yaml`, or let `vens init` write it:

```yaml
schema_version: 2
project:
  name: "my-api"
context:
  exposure: "internet"          # internal | private | internet
  data_sensitivity: "high"      # low | medium | high | critical
  business_criticality: "high"  # low | medium | high | critical
```

Scan, then rate. OpenAI is shown; for Anthropic, Google AI or local Ollama, pass [`--llm`](https://venslabs.github.io/vens/reference/generate/#-llm-provider) and that provider's variables.

```bash
export OPENAI_API_KEY="sk-..." OPENAI_MODEL="gpt-5.4-mini"
trivy image python:3.11-slim --format json --output report.json

# Your CycloneDX SBOM's serialNumber; a fresh UUID is fine for a first try
SBOM_SERIAL="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"
vens generate --config-file config.yaml --sbom-serial-number "$SBOM_SERIAL" report.json output.vex.json
```

Each CVE in `output.vex.json` gets a rating, like this one from the worked example:

```json
"ratings": [{
  "method": "OWASP",
  "severity": "high",
  "score": 32.9375,
  "vector": "SL:9/M:4/O:9/S:9/ED:9/EE:5/A:9/ID:8/LC:2/LI:1/LAV:7/LAC:7/FD:7/RD:5/NC:2/PV:3"
}]
```

Sort by severity, then by score: [Prioritize a CVE backlog](https://venslabs.github.io/vens/guides/prioritize-cves/) shows how. To skip the scan, [examples/quickstart](examples/quickstart/) has a Trivy report of `python:3.11-slim`: 107 findings over 45 vulnerability ids.

## Configuration

The example leaves out `data_subjects`, `detection` and `traceability`: vens warns and uses a fallback for each. Every field is in the [config.yaml reference](https://venslabs.github.io/vens/reference/config-schema/); a file written for vens v0.6 needs the [migration](https://venslabs.github.io/vens/reference/config-schema/#migrating).

## Command Reference

Every flag of [`vens generate`](https://venslabs.github.io/vens/reference/generate/), [`vens init`](https://venslabs.github.io/vens/reference/init/) and [`vens enrich`](https://venslabs.github.io/vens/reference/enrich/), which copies the ratings into a Trivy report, is on its reference page.

## Learn More

- [Quickstart](https://venslabs.github.io/vens/getting-started/quickstart/): your first VEX
- [config.yaml reference](https://venslabs.github.io/vens/reference/config-schema/): every field
- [GitHub Actions](https://venslabs.github.io/vens/guides/github-actions/): rate and gate in CI
- [GitLab CI](https://venslabs.github.io/vens/guides/gitlab-ci/): the same in a GitLab pipeline
- [Dependency-Track](https://venslabs.github.io/vens/guides/dependency-track/): the ratings on your findings
- [DefectDojo](https://venslabs.github.io/vens/guides/defectdojo/): findings with the vens severity
- [Limitations](https://venslabs.github.io/vens/concepts/limitations/): vens does not check reachability, and the evaluation of v0.7.0 reads ["requirements not met"](https://github.com/venslabs/vens-kpi/tree/main/campaigns/v0.7.0-c3)
- [Documentation](https://venslabs.github.io/vens/): installation, guides, reference

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Apache License 2.0 - See [LICENSE](LICENSE)

[docs-img]: https://img.shields.io/badge/docs-venslabs.github.io%2Fvens-blue?logo=readthedocs&logoColor=white
[docs]: https://venslabs.github.io/vens/
[release-img]: https://img.shields.io/github/release/venslabs/vens.svg?logo=github
[release]: https://github.com/venslabs/vens/releases
[ci-img]: https://github.com/venslabs/vens/actions/workflows/main.yml/badge.svg
[ci]: https://github.com/venslabs/vens/actions/workflows/main.yml
[go-report-img]: https://goreportcard.com/badge/github.com/venslabs/vens
[go-report]: https://goreportcard.com/report/github.com/venslabs/vens
[license-img]: https://img.shields.io/badge/License-Apache%202.0-blue.svg
[license]: https://github.com/venslabs/vens/blob/main/LICENSE
[github-downloads-img]: https://img.shields.io/github/downloads/venslabs/vens/total?logo=github
