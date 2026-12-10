# Installation

Run vens in GitHub Actions, or install it locally one of three ways, then set up a model.

---

## GitHub Action

In GitHub Actions, add [`venslabs/vens-action`](https://github.com/marketplace/actions/vens-action) after your scan step: it installs vens, runs `vens generate` and exposes severity counts you can fail the build on. See the **[GitHub Actions guide](../guides/github-actions.md)**.

---

## Run Vens locally

### Prerequisites

vens is not a scanner: it reads the JSON report of [Trivy](https://trivy.dev/latest/getting-started/installation/) or [Grype](https://github.com/anchore/grype#installation), so install one of them. You also need a model: see [Configure an LLM provider](#configure-an-llm-provider).

### Option 1 — Go install (recommended for developers)

```bash
go install github.com/venslabs/vens/cmd/vens@latest
vens --version
```

`$(go env GOPATH)/bin` must be in your `PATH`. To pin a version: `go install github.com/venslabs/vens/cmd/vens@v0.7.0`.

---

### Option 2 — Trivy plugin (recommended for Trivy users)

If you use Trivy, install vens as a [Trivy plugin](https://trivy.dev/docs/latest/plugin/). It fetches the release binary for your platform.

```bash
trivy plugin install github.com/venslabs/vens
trivy vens --version
```

Every `vens` command in these docs then runs as `trivy vens`, with the same flags:

```bash
SBOM_UUID="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"
trivy vens generate --config-file config.yaml --sbom-serial-number "$SBOM_UUID" report.json output.vex.json
trivy vens enrich --vex output.vex.json --output enriched-report.json report.json
```

---

### Option 3 — Prebuilt binary

Assets on the [releases page](https://github.com/venslabs/vens/releases) are named `vens-<tag>-<os>-<arch>.tar.gz`, for linux, darwin and windows on amd64 and arm64. Replace `v0.7.0` with the tag you want.

=== "Linux and macOS"

    ```bash
    OS=linux     # or darwin
    ARCH=amd64   # or arm64
    curl -L "https://github.com/venslabs/vens/releases/download/v0.7.0/vens-v0.7.0-$OS-$ARCH.tar.gz" | tar -xz
    sudo mv vens /usr/local/bin/
    vens --version
    ```

=== "Windows"

    ```powershell
    curl.exe -L -o vens.tar.gz https://github.com/venslabs/vens/releases/download/v0.7.0/vens-v0.7.0-windows-amd64.tar.gz
    tar.exe -xzf vens.tar.gz
    New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\Programs\vens" | Out-Null
    Move-Item -Force vens.exe "$env:LOCALAPPDATA\Programs\vens\"
    $env:Path = "$env:LOCALAPPDATA\Programs\vens;$env:Path"
    vens --version
    ```

    On arm64, take the `windows-arm64` archive. The Windows archives hold `vens.exe` and ship from v0.6.0 on. The `$env:Path` line lasts for the current PowerShell session: add the folder to your user PATH to keep it.

---

### Verify the download

Each release publishes `SHA256SUMS` and its Sigstore bundle `SHA256SUMS.sigstore.json`, signed with [cosign](https://github.com/sigstore/cosign) in keyless mode: the signing identity is the release workflow itself, with no long-lived key. Download both beside your archive, then:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/venslabs/vens/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS

sha256sum --check --ignore-missing SHA256SUMS
```

Releases also carry a GitHub build-provenance attestation: `gh attestation verify <archive> --repo venslabs/vens`.

---

### Configure an LLM provider

vens asks a model closed questions about each CVE and expects structured JSON back. Pick one provider and export its variables:

| Provider | Flag | Key | Model variable, default |
|---|---|---|---|
| OpenAI | `--llm openai`, the default | `OPENAI_API_KEY` | `OPENAI_MODEL`, `gpt-5.4-mini` |
| Anthropic | `--llm anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_MODEL`, `claude-sonnet-4-6` |
| Google AI | `--llm googleai` | `GOOGLE_API_KEY` or `GEMINI_API_KEY` | `GOOGLE_MODEL`, `gemini-2.5-flash` |
| Ollama, local | `--llm ollama` | none | `OLLAMA_MODEL`, required, no default |

For Anthropic, for example, export its variables and add `--llm anthropic` to every `vens generate`:

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
export ANTHROPIC_MODEL="claude-sonnet-4-6"
```

`--llm` defaults to `auto`, which means OpenAI: vens never picks a provider from your environment. Leave out `--llm anthropic` and vens calls OpenAI with any `OPENAI_API_KEY` still exported, and you pay for that run; with none, it stops with `openai: OPENAI_API_KEY is not set`.

For Ollama, pull a model on the host that runs it, and pass `--llm ollama`:

```bash
ollama pull llama3.1:70b
export OLLAMA_MODEL="llama3.1:70b"
export OLLAMA_HOST="http://ollama.internal:11434"   # only when Ollama runs on another host than vens
```

With Ollama, nothing leaves the machine that runs it: see [Privacy and data flow](../concepts/privacy-and-data-flow.md). [Choosing an LLM](../concepts/choosing-a-model.md) compares models, the [`--llm-seed` reference](../reference/generate.md#-llm-seed-int) says which providers take a seed, and [Troubleshooting](../troubleshooting.md#unable-to-parse-llm-output) covers a model that returns malformed JSON.

!!! warning "LLM cost"
    vens does not estimate cost. Run once and read your provider's billing, or count the tokens of the `batch-*.prompt` and `batch-*.response` files that `--debug-dir` writes. For runs with no API cost, or air-gapped ones, use Ollama.

---

## Next step

Generate your first VEX: **[Quickstart](quickstart.md)**.
