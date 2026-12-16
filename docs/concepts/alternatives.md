# Vens vs. alternatives

**Who this is for:** anyone comparing vens with the tools around it.

vens does one job: given a Trivy or Grype report, it rates each CVE with OWASP Risk Rating in the context you declare in `config.yaml`. It is not a scanner, checks no reachability, suppresses nothing and keeps no history. The table shows where other tools sit and how they chain with vens.

| Tool | What it does | What you get | With vens |
|---|---|---|---|
| **Trivy, Grype, Syft**, commercial scanners | find the CVEs in an image, a filesystem or an SBOM | findings with a generic severity | upstream: vens reads their report, and has no CVE database, package detection or SBOM generation of its own |
| **[vexctl](https://github.com/openvex/vexctl)** | a person writes and signs OpenVEX statements, such as `not_affected` with a justification | statuses a named person stands behind | rank with vens, then write vexctl statements for the few CVEs you decide to suppress; vens publishes no status |
| **[vexllm](https://github.com/AkihiroSuda/vexllm)** (archived) | an LLM marked CVEs `not_affected` in OpenVEX | an answer to "should I hide this CVE?" | vens answers "how urgent is it compared to the others?" and hides nothing; vexllm is no longer maintained |
| **[SSVC](https://certcc.github.io/SSVC/)** | a fixed decision table over a few answers on exposure and mission impact, no model | Defer, Scheduled, Out-of-Cycle or Immediate | a transparent, table-driven category; vens gives a severity and a score per CVE instead |
| **[CVE_Prioritizer](https://github.com/TURROKS/CVE_Prioritizer)** | combines CVSS, EPSS and CISA KEV, with no deployment context | buckets from Priority 1+ to Priority 4 | a generic baseline; vens adds the context that triple cannot see |
| **[Dependency-Track](https://dependencytrack.org/)**, DefectDojo, OpenCVE, Faraday, ASPM platforms | track findings over time, with policy and dashboards | history and reports | downstream: Dependency-Track 5.1+ imports vens's VEX and keeps the vector and score on each matching finding ([guide](../guides/dependency-track.md)); DefectDojo imports it as findings with the vens severity ([guide](../guides/defectdojo.md)) |
| **Trivy and Grype `--vex`** | hide the findings a VEX marks not affected or fixed | a filtered scan | not a way to read vens's ratings: see [Who consumes a VEX file?](what-is-vex.md#who-consumes-a-vex-file) |
| **Semgrep, Snyk Reachability, Endor Labs, Socket** | analyze your code to tell whether a vulnerable path is reached | reachability verdicts | a stronger signal than vens's, since they inspect your code; vens does not read their conclusions, and pasted into `notes` they reach only the model's other answers |

Use vens when reachability analysis is out of reach (budget, closed source, a polyglot stack, an early evaluation) and you still want a ranking that uses your context, not CVSS alone. What it does not guarantee is in [Limitations](limitations.md).

---

## See also

- **[What is a VEX file?](what-is-vex.md)**
- **[CVSS vs OWASP contextual](cvss-vs-owasp.md)**
- **[Limitations](limitations.md)**
