# Troubleshooting

When a `vens generate` run fails or surprises you, rerun it with debug output:

```bash
DEBUG=1 vens generate \
  --debug-dir ./vens-debug \
  --config-file config.yaml \
  --sbom-serial-number "urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')" \
  report.json vex.json
```

`--debug-dir` writes the prompts and the raw reply of every LLM call, with `answers.json`, in a `run-*` subdirectory of its own for each run. `DEBUG=1` raises the log level to `debug` and shows the questions planned for each CVE and the CVEs of each batch.

---

## `--config-file is required`

`vens generate` needs a [`config.yaml`](reference/config-schema.md): pass `--config-file config.yaml`.

---

## `sbom-serial-number is required`

Pass the `serialNumber` of the CycloneDX SBOM paired with the scan, in `urn:uuid:<uuid>` form (`jq -r .serialNumber sbom.cdx.json`), or make one up for a one-off run:

```bash
SBOM_UUID="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"
vens generate --config-file config.yaml --sbom-serial-number "$SBOM_UUID" report.json vex.json
```

To keep the BOM-Links stable across CI builds, see [`--sbom-serial-number`](reference/generate.md#-sbom-serial-number-urnuuid).

---

## `context.exposure must be one of [internal private internet]`

A value off its list, or a required field missing: see [Load errors and warnings](reference/config-schema.md#load-errors).

---

## `config.yaml has no schema_version`

A file written for vens v0.6 or earlier, or a `schema_version` other than the integer `2`: see [Load errors and warnings](reference/config-schema.md#load-errors), then [Migrating from vens v0.6](reference/config-schema.md#migrating).

---

## `unknown key` in `config.yaml`

A key schema 2 does not have, usually a typo such as `tracability`: see [Load errors and warnings](reference/config-schema.md#load-errors).

---

## `context.detection ...` or `context.traceability ...` is refused

A shape the new fields do not take, such as a missing channel or a list: see [Load errors and warnings](reference/config-schema.md#load-errors).

---

## Warnings at load: `... is not declared`

The run goes on with the fallback the warning states; declare the field to remove it. See [Warnings](reference/config-schema.md#warnings).

---

## `strict: ...`

A `--strict` run refused a worst-case fallback. It writes no VEX and no attestation, and leaves the files an earlier run wrote as they were. Three causes:

- **`strict: context.data_subjects, context.detection, context.traceability not declared`**: at load, before any LLM call. Declare the fields it names.
- **`strict: N vulnerabilities would fall back to a worst case, so no LLM call is made`**: the scan holds CVEs with no usable CVSS v3 vector, or no description. The error lists each CVE and its cause. This comes from the scanner's report, not from your config, so such a scan cannot pass `--strict`: run without it and watch the `cvss_v3_missing` counter, or use a scanner database that carries the vectors.
- **`strict: the answer to ... reads as cannot_tell ... stopping the run`**: the model could not decide one question for one CVE, or answered off its list. Read that call's `.response` in `--debug-dir`: the reasoning says what was missing, often something `notes` can state.

See **[`--strict`](reference/generate.md#-strict)**.

---

## What the counters in the run summary mean

The `Scoring run finished` line counts, per CVE, each fallback the run used:

- `<factor>_cannot_tell`, such as `privacy_cannot_tell`: the model answered `cannot_tell`, or off its list, so the question's worst answer applied. A CVE with no description counts in `motive_cannot_tell`, `opportunity_cannot_tell` and `ease_of_exploit_cannot_tell`.
- `detection_undeclared`, `traceability_missing`, `data_subjects_missing`, `availability_requirement_missing`: a field left out of `config.yaml`. Declare it.
- `cvss_v3_missing`: the CVE has no usable CVSS v3 vector, so Loss of confidentiality, integrity and availability took 9.

A counter that is high for one question across most CVEs points at missing context: read a few of that question's replies in `--debug-dir`. Every counter is in **[The run summary](reference/generate.md#the-run-summary)**; `answers.json` gives them per CVE.

---

## `openai: OPENAI_API_KEY is not set` { #no-llm-backend-detected }

The provider vens uses has no key. `--llm` defaults to OpenAI whatever else is exported, so pass the flag for another provider:

| Error | Fix |
|---|---|
| `openai: OPENAI_API_KEY is not set` | export `OPENAI_API_KEY`, or pass `--llm` for the provider you use |
| `anthropic: ANTHROPIC_API_KEY is not set` | export `ANTHROPIC_API_KEY` |
| `google: set GOOGLE_API_KEY or GEMINI_API_KEY` | export one of them |
| `ollama: set the OLLAMA_MODEL environment variable` | export `OLLAMA_MODEL` |

See [Configure an LLM provider](getting-started/installation.md#configure-an-llm-provider).

---

## `unable to parse LLM output`

A reply was not the JSON its schema asks for: not JSON, cut short, or of another shape. vens reads it as no answer for the CVEs it should have carried, keeping any answer in it that is a JSON object, logs a `WARN` quoting the start of the reply, counts it under `defects.reply_unreadable`, and asks once more for the CVEs left without an answer. A CVE still without one stops the run, no VEX is written, and the error ends with what vens could not read:

```text
failed to generate risk scores: model returned no answer to Motive (M) for CVE-2024-1234 after asking again; stopping the run: unable to parse LLM output: the reply is not JSON: unexpected end of JSON input: "{\"answers\":[{\"vulnId\":\"CVE-2024-1234\",\"reasoning\":\"The parser"
```

Possible causes:

- **A small or local model that does not hold to the JSON.** vens asks, per question, for one named answer and one sentence of reasoning per CVE. On the scoring of earlier versions, which asked for four component scores per CVE, models under 7B parameters often failed on batches of 10. These Ollama notes come from then, not rechecked on the v0.7.0 questions:
    - `llama3.1:70b`, `llama3.3:70b`: held the default batch size of 10.
    - `llama3.1:8b`, `mistral:7b`: worked with `--llm-batch-size 3` to `5`.
    - Anything smaller (`phi3:mini`, `gemma:2b`): frequent failures, smoke tests only.
- **A small context window cut the prompt.** Lower `--llm-batch-size`.
- **A provider-side safety filter** trimmed the reply. Each reply vens could not read is whole in its `batch-NNNNN.response`, in the run's `run-*` directory of `--debug-dir`, next to the two prompts that produced it.

---

## My OWASP scores change between two runs with the same config

This can happen: cloud providers do not promise deterministic decoding, even at temperature 0 (see [`--llm-seed`](reference/generate.md#-llm-seed-int)). vens computes the rating in Go from named answers, so the same answers always give the same rating; a rating moves only when an answer changes.

- For a record at a fixed point in time, pin a local Ollama model version, pass `--llm-temperature 0 --llm-seed <n>`, and keep the `--debug-dir` output: it holds exactly what was sent and returned.
- When one CVE jumps across severities, compare the two runs' `answers.json` to see which answer changed, read that question's reasoning in its `.response`, and state the missing fact in `notes` if you can.

---

## Rate limit errors (OpenAI / Anthropic / Google AI)

vens retries a rate-limited call up to 10 times, 10 seconds apart. If you still hit the ceiling, lower `--llm-batch-size` (default `10`), move to a model tier with higher quotas, or run bulk scans on Ollama.

---

## `failed to detect input format`

The input is neither a Trivy nor a Grype JSON report. Force the parser with `--input-format trivy` or `--input-format grype`; for another scanner, convert its output to one of these first.

---

## `cannot generate VEX: ... (empty BOMRef)`

A row of the report gives vens nothing to point the VEX at: no usable PURL and no package ID (for Trivy, no package name either). vens stops before any LLM call and writes no VEX. The error names CVEs, not rows: find each CVE's row with no PURL and no package ID, fix or remove it, and run again.

---

## What happens if the LLM fails on one batch?

Each batch, of `--llm-batch-size` CVEs, makes one call per question. A provider error fails the whole run; a CVE the model leaves out or answers badly is handled CVE by CVE:

- **Rate limit**: retried as above. If every retry fails, the run exits non-zero and writes no VEX, since a partial one would mislead.
- **Network error or provider outage**: the same.
- **A call the provider truncates**: vens asks each half of its CVEs on its own, down to one CVE.
- **CVEs left out of a reply, or a reply that cannot be read**: vens asks for them once more, in one call. One still missing stops the run, names the question and the CVEs, and writes no VEX.
- **`cannot_tell`, or an answer off the list**: the question's worst answer applies and is counted; `--strict` stops the run instead.
- **An adjustment reply that cannot be read**: the CVE keeps the levels its questions gave, counted under `defects`.

In CI, let the step fail the build on any LLM error, or set `continue-on-error: true` and gate the next step on a VEX file that exists and is not empty.

---

## "No vulnerabilities found in the report"

vens logs this warning and writes a VEX with no vulnerabilities. Either the scanner found nothing, or a `--severity` filter was too strict: scan again without it.

---

## All my CVEs cluster in the same score range

Some sameness is built in: Skill level, Ease of discovery and Awareness are 9 on every finding, and Size follows `exposure`, so the likelihood never falls below MEDIUM. If nearly every CVE gets the same severity and close scores, look at what they share:

1. The run summary's counters: a field left out (`detection_undeclared`, `traceability_missing`) gives every finding the same worst case, and a high `*_cannot_tell` means the model could not tell that question apart from CVE to CVE.
2. The three required fields: do they match production? An `exposure: internal` on a public service is a common slip.
3. `controls`: only the ones really in place.
4. `notes`: two or three sentences of architecture; every question shows them.
5. A small local model: on earlier versions, small models sometimes gave flat scores even with valid JSON ([above](#unable-to-parse-llm-output)). Their answers to the v0.7.0 questions are not measured: read them in `--debug-dir`.

See the anti-patterns in [Describe your system context](guides/configuration.md#anti-patterns).

---

## `sbom-serial-number must start with 'urn:uuid:'`

The value needs the prefix, as in `urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79`. See [`--sbom-serial-number`](reference/generate.md#-sbom-serial-number-urnuuid).

---

## Output VEX has no `analysis.detail` / no reasoning

By design: the VEX stays a plain CycloneDX document. `--attest` writes a sidecar with, per CVE, one line per question answered. `--debug-dir` keeps the raw replies:

```bash
vens generate --debug-dir ./debug --config-file config.yaml \
  --sbom-serial-number "urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')" report.json vex.json
ls debug/run-*/
# answers.json  batch-00001.human.prompt  batch-00001.response  batch-00001.system.prompt  ...
```

Each `batch-NNNNN.response` is the model's reply to one question, answers and reasoning, for the CVEs of the `batch-NNNNN.human.prompt` beside it. `answers.json` gives each CVE's answers and levels without the reasoning. Each CVE's score, severity and vector are also logged at `INFO`.

---

## DefectDojo findings are named `None:None`

DefectDojo does not resolve the BOM-links of the VEX yet ([DefectDojo#17208](https://github.com/DefectDojo/django-DefectDojo/pull/17208)). Until your DefectDojo has the fix, import [one merged file](guides/defectdojo.md#until-the-fix-ships-one-file).

---

## Still stuck?

Open an issue at [github.com/venslabs/vens/issues](https://github.com/venslabs/vens/issues) with the exact command line, your `vens --version`, the `config.yaml`, and the `--debug-dir` files that show the problem. Redact them first: the prompts hold your `notes` verbatim.
