# GitLab CI

Add the [vens CI/CD component](https://gitlab.com/explore/catalog/venslabs/vens-component) after a Trivy or Grype scan to re-score every CVE in your project's context and write a CycloneDX VEX.

## Quickstart

```yaml
include:
  - component: gitlab.com/venslabs/vens-component/vens@0.1.0
    inputs:
      report: reports/trivy.json
      sbom-serial-number: urn:uuid:<one-per-service>
      llm-provider: openai
      llm-model: gpt-5.4-mini
      fail-on-severity: critical

trivy:
  stage: test
  image:
    name: aquasec/trivy:latest
    entrypoint: [""]
  script:
    - mkdir -p reports
    - trivy image --format json --output reports/trivy.json python:3.11-slim
  artifacts:
    paths: [reports/trivy.json]

vens:
  needs: [trivy]
```

Put your provider's API key in a masked CI/CD variable named `VENS_LLM_API_KEY` (Settings > CI/CD > Variables). Your context goes in `.vens/config.yaml`, see [Describe your context](configuration.md).

The job writes the VEX as an artifact (`reports/vens.vex.json` by default) and fails when a CVE is rated at or above `fail-on-severity`. Set `attest: true` for the [CDXA attestation](../reference/generate.md) and `enrich: true` for the Trivy report with the rating on each row.

## With to-be-continuous and Dependency-Track

If your pipeline uses the [to-be-continuous Dependency-Track template](https://gitlab.com/to-be-continuous/dependency-track), pass the SBOM instead of a serial:

```yaml
    inputs:
      report: reports/trivy.json
      sbom: reports/docker-sbom.cyclonedx.json
```

The VEX links to that SBOM and lands next to it as `reports/docker-sbom.vex.json`, the name the template looks for. Run vens before the Dependency-Track job and set its `upload-vex` input to `true`. See [Send the scores to Dependency-Track](dependency-track.md) for what happens on the Dependency-Track side.

## Self-managed GitLab

The Catalog is per instance. Mirror `gitlab.com/venslabs/vens-component` into your instance and include it from there, for example `component: $CI_SERVER_FQDN/security/vens-component/vens@0.1.0`. Runners need to reach github.com, where the job downloads vens and checks it against the release's `SHA256SUMS`, and your LLM provider.

All inputs are listed in the [component README](https://gitlab.com/venslabs/vens-component).
