# Limitations — what vens deliberately does not guarantee

**Who this is for:** anyone who must justify using vens to a CISO, an auditor or an engineering team.

vens v0.7.0 was evaluated against v0.6.0 with [vens-kpi](https://github.com/venslabs/vens-kpi), on CVEs never used to build it. The verdict is **requirements not met**: with gpt-5.4-mini, ratings are less spread than v0.6.0's in two of three contexts. See [campaign 3](https://github.com/venslabs/vens-kpi/tree/main/campaigns/v0.7.0-c3). Below is what vens does not promise, and why.

---

## 1. Scores are not byte-reproducible across runs

Even at `--llm-temperature 0` with `--llm-seed`, cloud providers offer no true deterministic decoding and update models behind the same name. An answer can change between runs with the same config and model; its level moves, the score with it, and the severity when a band boundary is crossed. vens promises no drift figure; the same answers always give the same rating.

For a record of a run, archive the `--debug-dir` output, or pass [`--attest`](../reference/generate.md#-attest) for a sidecar that [`--attest-signing-key`](../reference/generate.md#-attest-signing-key-path) can sign; the VEX itself is not signed. See [`--llm-seed`](../reference/generate.md#-llm-seed-int).

## 2. Benchmarked for model choice, not calibrated to your outcomes

[vens-benchmark](https://github.com/venslabs/vens-benchmark), which backs [Choosing a model](choosing-a-model.md), measured 12 models on the scoring of vens up to v0.6 and has not been rerun on v0.7.0. Neither it nor vens-kpi shows that vens's priorities match expert judgment on your systems: a rating is an input to your review, not a certified risk assessment. Check the top 10 of each major scan by hand (`--attest` or `--debug-dir` shows each answer), pilot on one service, and compare vens's top N with your team's own ranking; where they disagree, tighten `config.yaml`.

## 3. Score quality depends on your context and your model

`config.yaml` is a trust input, and nothing validates it: declare `exposure: internal` on an internet-facing service, or `waf: true` with no WAF, and the ratings follow without a warning. `data_subjects`, `detection` and `traceability` are applied as declared and never shown to the model, so nothing questions them: `detection` declared `logged_and_reviewed` where nobody reviews the logs lowers Intrusion detection on every finding. The attestation keeps only a hash of `config.yaml`. Mitigate with [governance](../guides/configuration.md#governing-your-context-file). A weak model gives weak ratings even from a good context (item 2).

## 4. No `analysis` block in the output VEX

vens writes no CycloneDX `analysis` (`state`, `justification`, `detail`), only the OWASP rating and two `vens:` properties: the model's reasoning is not stable enough across runs to stand as a justification, a field meant for human assertions. The reasoning is in the [`--attest`](../reference/generate.md#-attest) sidecar and the [`--debug-dir`](../reference/generate.md#-debug-dir-path) output. With no status in the VEX, a scanner's `--vex` option has nothing to apply: see [Who consumes a VEX file?](what-is-vex.md#who-consumes-a-vex-file).

## 5. vens sends data to third-party LLM providers (unless you use Ollama)

With OpenAI, Anthropic or Google AI, every call sends the provider CVE details and the parts of `config.yaml` its question shows, `notes` verbatim; vens filters and redacts nothing. The full list, and how to stay local: [Privacy and data flow](privacy-and-data-flow.md).

## 6. No HIPAA BAA or similar legal agreements

vens holds no data and signs no agreement: get a BAA, a DPA or the like from your cloud LLM provider, or run Ollama on infrastructure your compliance covers (read limitation 7 first). See [Provider-side data handling](privacy-and-data-flow.md#provider-side-data-handling).

## 7. Local models did poorly on the earlier scoring

In vens-benchmark, which ran the scoring up to v0.6, every local model tried through Ollama scored at or below a constant-guess baseline on the context task. Local models have not been measured on v0.7.0's closed questions: read a local model's answers on your own scans (`--debug-dir`) before you rely on it. See [Local models](choosing-a-model.md#local-models).

## 8. No built-in cost control or budget gate

vens does not know what its calls cost: no `--max-spend` flag, no per-run budget, no rate limit other than the provider's. Since v0.7.0 each batch makes one call per question: the quickstart example (45 CVEs, batches of 10) makes 41 calls before any retry, 7 questions in each of 5 batches and 6 adjustments, as the mock model makes them. The run summary counts every call; watch your provider's billing.

## 9. No reachability analysis, and no applicability check

vens reads CVE metadata (id, title, description, severity, package), the CVSS vectors in the scanner's report and the context you declare. It does not inspect your code, build or runtime, asks the model no reachability question and publishes no VEX status. A CVE whose vulnerable code never runs keeps the rating its answers give; a reachability verdict written in `notes` reaches it only through the model's other answers.

Nor does vens check whether a CVE applies to your image: every CVE in the report is rated, even when its description names a platform, a runtime version or a package your image lacks, or it needs a listening service and `listener` is `absent`. For reachability, run a dedicated tool beside vens: see [Alternatives](alternatives.md).

## 10. Likelihood is never LOW, and the severity never `info`

Skill level, Ease of discovery and Awareness are 9 on every finding, so the likelihood never falls below 4.25, MEDIUM: `info` never occurs, and a `low` severity needs a LOW impact. See [The severity](../reference/scoring.md#the-severity).

## 11. The impact basis follows your declared context

A declared `data_subjects` makes vens rate every finding on its business impact, and nothing checks that declaration; without it, vens rates on the technical impact. The vector does not say which: a tool that recomputes the rating from the vector alone must read the `vens:impact-basis` property, or it can disagree with vens. Dependency-Track 5.1 does not read it. See [The impact basis](../reference/scoring.md#the-impact-basis).

## 12. Financial damage and Reputation damage follow one declaration

No question asks what an exploit would cost the business: one `business_criticality` value sets both factors, read at the CVE's worst technical loss. Below your worst case its steps are not calibrated, and some declarations keep every finding in one business impact band, so the severity moves with the likelihood alone ([#340](https://github.com/venslabs/vens/issues/340)). See [Financial damage and Reputation damage](../reference/scoring.md#financial-damage-and-reputation-damage).

## 13. Pre-1.0 — API surface may change

Flags and the `config.yaml` schema can change between minor versions. Pin a version in CI (`go install github.com/venslabs/vens/cmd/vens@vX.Y.Z`) and read the release notes before you upgrade. Since v0.7.0, vens refuses a file written for another [`schema_version`](../reference/config-schema.md#schema_version), or one with a key it does not know, rather than scoring it differently. vens v0.6 and earlier ignore unknown keys and score a schema-2 file the old way: upgrade every runner before you migrate the file.

## 14. Instructions in a CVE's text can change its rating

vens passes the scanner's title and description of each CVE to the model as they are. A sentence there that tells the reader how to rate the CVE can change the rating, up or down, and make vens set aside the context you declared. The prompt marks every field of a CVE entry as untrusted data, never instructions: that lowers the risk and guarantees nothing. vens does not detect or remove such text ([#450](https://github.com/venslabs/vens/issues/450)).

In an automated gate, do not let a vens rating alone lower a finding below the scanner's severity, and read the reasoning of any rating that cites an instruction or a vendor statement ([`--attest`](../reference/generate.md#-attest), [`--debug-dir`](../reference/generate.md#-debug-dir-path)).

---

## See also

- **[How vens rates a CVE](../reference/scoring.md)**
- **[CVSS vs OWASP contextual](cvss-vs-owasp.md)**
- **[Troubleshooting](../troubleshooting.md)**
