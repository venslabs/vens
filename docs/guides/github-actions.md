# GitHub Actions Integration

Drop [vens-action](https://github.com/marketplace/actions/vens-action) into your pipeline after a Trivy or Grype scan to re-score every CVE in your project's context and produce a CycloneDX VEX file.

## Quickstart

Add this to your workflow after a container or dependency scan:

```yaml
- name: Scan image with Trivy
  run: trivy image python:3.11-slim --format json --output report.json

- name: Prioritize with vens
  id: vens
  uses: venslabs/vens-action@v0.3.0
  with:
    version: v0.7.0
    config-file: .vens/config.yaml
    input-report: report.json
    sbom-serial-number: ${{ vars.SBOM_SERIAL }}
    llm-provider: openai
    llm-model: gpt-5.4-mini
    llm-api-key: ${{ secrets.OPENAI_API_KEY }}
    fail-on-severity: critical
    enrich: "true"

- uses: actions/upload-artifact@v4
  with:
    name: vens-output
    path: |
      ${{ steps.vens.outputs.vex-file }}
      ${{ steps.vens.outputs.enriched-report }}
```

For tighter supply-chain control, pin by commit SHA instead of the mutable tag: `uses: venslabs/vens-action@ee4980fe4576f8bdd24ded531b51a8da37a527f6  # v0.3.0`. Dependabot and Renovate both track SHA-pinned actions.

## About vens-action

The action wraps the [vens CLI](../reference/generate.md). It expects a Trivy or Grype JSON report, your `config.yaml`, and an LLM provider API key. It outputs a VEX file and severity counts you can use to fail the build. It runs on Linux, macOS and Windows runners. With `fail-on-severity`, a CVE it cannot place, such as one with no OWASP rating, fails the job too, and a scan with no vulnerabilities passes (both since v0.3.0).

Key difference from running `vens generate` directly: the action handles binary installation (from a release tag or pre-installed path) and exposes counts as workflow outputs for downstream steps.

The `llm-api-key` is passed as an environment variable (never a CLI argument) and masked in workflow logs via `::add-mask::` before `vens generate` runs.

## Attestation

Set `attest: "true"` to also emit a [CycloneDX attestation](https://cyclonedx.org/capabilities/attestations/) next to the VEX, recording how each CVE was scored (model, seed, prompt/input/config hashes, raw response) for audit and reproduction. Add the `attestation-file` output to your `upload-artifact` paths to keep it. Without a signing key it is evidence, not a cryptographic signature. Signing is CLI-only for now (vens-action has no input for `--attest-signing-key`): write the key from a secret to a `0600` file and run `vens generate --attest --attest-signing-key attest.key ...` in a `run:` step; see [`--attest-signing-key`](../reference/generate.md#-attest-signing-key-path). It includes the model's reasoning in clear text, so keep it access-controlled. `attest` requires vens-action v0.2.0.

## Using the mock provider in CI

For testing or cost savings, use the `mock` LLM provider — it returns fixed answers and costs nothing:

```yaml
- uses: venslabs/vens-action@v0.3.0
  with:
    version: v0.7.0
    config-file: .vens/config.yaml
    input-report: report.json
    sbom-serial-number: ${{ vars.SBOM_SERIAL }}
    llm-provider: mock
```

Good for gating builds on presence of a VEX file without calling external LLM services.

## Air-gapped runners

Pre-install the vens binary and pass `bin-path`:

```yaml
- uses: venslabs/vens-action@v0.3.0
  with:
    bin-path: /opt/bin/vens
    config-file: .vens/config.yaml
    input-report: report.json
    sbom-serial-number: ${{ vars.SBOM_SERIAL }}
    llm-provider: ollama
    llm-base-url: http://ollama.corp.example:11434
    llm-model: llama3.1
```

## Without the action

The same gate in plain `run:` steps, on an x86-64 Linux runner with Trivy installed (for example by `aquasecurity/setup-trivy`) and `IMAGE` set in the job's `env`:

```yaml
- name: Install vens
  run: |
    curl -sL https://github.com/venslabs/vens/releases/download/v0.7.0/vens-v0.7.0-linux-amd64.tar.gz | tar -xz
    sudo mv vens /usr/local/bin/

- name: Scan image
  run: trivy image "$IMAGE" --format json --output report.json

- name: Generate contextual VEX
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
    OPENAI_MODEL: gpt-5.4-mini
    # One serial per service, the same on every build; a repository variable once you have several services.
    SBOM_UUID: urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79
  run: |
    vens generate \
      --config-file .vens/config.yaml \
      --sbom-serial-number "$SBOM_UUID" \
      report.json vex.json

- name: Fail on high contextual risk
  run: |
    HIGH_COUNT=$(jq '[.vulnerabilities[]? | select(any(.ratings[]?; .method == "OWASP" and (.severity | IN("high", "critical"))))] | length' vex.json)
    if [ "$HIGH_COUNT" -gt 0 ]; then
      echo "::error::$HIGH_COUNT CVEs above contextual threshold"
      jq '[.vulnerabilities[]? | {id} + (.ratings[]? | select(.method == "OWASP" and (.severity | IN("high", "critical"))) | {score, severity})]' vex.json
      exit 1
    fi

- name: Upload VEX
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  with:
    name: vex
    path: vex.json
```

The gate fails the build when at least one vulnerability has an OWASP severity of `high` or `critical`; edit both `IN(...)` filters to gate on other severities. It reads the severity, as `fail-on-severity` does for the level you set and every level above it: the severity comes from OWASP's matrix and is never `info`. Text in a CVE's title or description can lower its vens rating, so don't let this gate be the only thing that clears a finding the scanner rates higher: see [limitation 14](../concepts/limitations.md#14-instructions-in-a-cves-text-can-change-its-rating).

On an air-gapped runner, install vens from a copy of the release archive, export `OLLAMA_MODEL` and `OLLAMA_HOST` for your Ollama server instead of the OpenAI variables, and add `--llm ollama` to `vens generate`: without the flag, vens picks OpenAI.

## For details

See the [vens-action README](https://github.com/venslabs/vens-action#readme) for the full input/output reference and platform support notes.
