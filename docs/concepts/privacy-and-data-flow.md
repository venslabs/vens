# Privacy and data flow

**Who this is for:** anyone (security, GRC, compliance, platform) who needs to know exactly what leaves their network when they run `vens generate`.

---

## TL;DR

| Data | Sent to the LLM provider? | Sent anywhere else? |
|---|---|---|
| CVE identifier (e.g. `CVE-2024-1234`) | ✅ Yes | ❌ No |
| CVE description / title from your scanner report | ✅ Yes | ❌ No |
| Package name, version, fixed version | ✅ Yes | ❌ No |
| Scanner severity label | ✅ Yes | ❌ No |
| CVSS vectors | ✅ Some metrics: `AV`, `AT`, `PR`, `UI` to the Opportunity question, `AC`, `AT`, `PR`, `UI` to Ease of exploit; the full vectors, with each source's severity, only in a flagged CVE's adjustment | ❌ No |
| `config.yaml` fields shown in every call: `project.name`, `project.description`, `exposure`, `listener` (when `present` or `absent`), `notes` | ✅ Yes — **including the `notes` field verbatim** | ❌ No |
| `config.yaml` fields shown to the questions they concern: `business_criticality`, `data_sensitivity`, `compliance_requirements`, and the `waf`, `ddos_protection`, `segmentation`, `zero_trust` and `antivirus` controls set to `true` | ✅ Yes | ❌ No |
| `config.yaml` fields vens reads alone: `data_subjects`, `detection`, `traceability`, `availability_requirement`; and `audit_requirement` and the `ids`, `siem`, `edr` controls, which move no score | ❌ Never | ❌ No |
| Your scanner report file as a whole | ❌ No — only the fields above are extracted | ❌ No |
| SBOM contents beyond vulnerability metadata | ❌ No | ❌ No |
| Source code, credentials, filesystem contents | ❌ Never | ❌ Never |

When you use **Ollama**, nothing leaves the machine running Ollama.

---

## What Vens sends per call

vens splits the CVEs into batches (default 10, `--llm-batch-size`). Each batch gets one call per question, and each flagged CVE one more call, the adjustment, when it has a field left to ask. A call sends the JSON Schema of the reply and:

- **a system prompt**, the same for the whole run: fixed instructions and your deployment, `project.name`, `project.description`, `exposure` with its meaning and attacker group, `listener` when `present` or `absent`, and the **`notes` field verbatim**;
- **a request**: each CVE's `vulnId`, `title`, `description`, scanner `severity` and packages (`pkgId`, `name`, `installedVersion`, `fixedVersion`), then one question with the fields and CVSS metrics it shows, and its closed answers;
- **for an adjustment**: the flagged CVE's entry, every CVSS vector published for it with its source and version, each source's severity, the quoted evidence of the flag, and the answers it was given.

Nothing else from the scanner report is sent.

---

## What about the `notes` field?

`notes` is free text the model reads with every question, and **it is sent verbatim**. Write what you would share with a security vendor: technologies, deployment, compensating controls. Keep out of it credentials, customer data, personal identifiers, and any codename or plan you may not share with the provider. If such text could end up there, [use Ollama locally](../getting-started/installation.md#configure-an-llm-provider).

---

## Provider-side data handling

Each provider has its own retention, training and privacy terms, and vens does not negotiate them for you: [OpenAI](https://openai.com/policies/api-data-usage-policies/), [Anthropic](https://www.anthropic.com/legal), [Google AI](https://ai.google.dev/gemini-api/terms). In a regulated environment, check how long prompts are kept, whether they train models, whether a BAA or equivalent exists for your plan, and where they are processed. If an answer is unacceptable, **use Ollama**.

---

## Local / air-gapped deployment

!!! warning "Ollama is never selected for you"
    `--llm` defaults to `auto`, and `auto` resolves to OpenAI. No environment variable changes that. Setting `OLLAMA_MODEL` and forgetting `--llm ollama` sends every prompt, including `notes` verbatim, to `api.openai.com` when `OPENAI_API_KEY` is still exported. With no key the run fails instead. On a machine that must stay local, pass `--llm ollama` and unset `OPENAI_API_KEY`.

With `OLLAMA_MODEL` set and `--llm ollama`, **no data leaves the machine running Ollama**: vens calls `http://localhost:11434`, or `$OLLAMA_HOST` inside your network, and needs no outbound connection once the model is pulled.

---

## Debug directory

`--debug-dir` writes, per run, every prompt sent and every raw reply (`batch-NNNNN.system.prompt`, `.human.prompt`, `.response`) and one `answers.json`. They hold your architecture and `notes`, every CVE id of the scan and the model's reasoning about each: keep them access-controlled. On Linux and macOS vens makes them readable by your user only (`0700` and `0600`). See [`--debug-dir`](../reference/generate.md#-debug-dir-path).

## Attestation file

`--attest` writes `<output>.attestation.cdx.json` next to the VEX: per scored CVE, the model and seed, SHA-256 hashes of the prompt, scanner report and `config.yaml`, and the **raw LLM response** (base64, not encrypted). Its claims state the CVEs and the model's reasoning in clear text: keep it access-controlled and out of public build artifacts. See [`--attest`](../reference/generate.md#-attest).

---

## See also

- **[Configuration guide](../guides/configuration.md)**: what to put, and not put, in `config.yaml`
- **[Limitations](limitations.md)**: what vens does not guarantee
