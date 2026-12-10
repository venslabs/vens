# CVSS vs OWASP contextual scoring

**Who this is for:** anyone who wants to know why a vens rating differs from the scanner's CVSS score.

---

## The one-sentence answer

**A CVSS base score describes the vulnerability. OWASP Risk Rating describes the risk to _your_ system.**

The base score is the same wherever the component runs. A CVE has as many OWASP ratings as there are systems running it. CVSS has environmental metrics for this, but they arrive empty: filling them takes a judgment per CVE and per asset. vens takes that context from a `config.yaml` you write once per service.

---

## A concrete example

*The CVE id and the levels below are illustrative, not a real published CVE or a recorded run.*

Two services both contain `libfoo-1.2.3` with a hypothetical CVE `CVE-XXXX-YYYY`. The CVE is a denial-of-service in a CSV parsing function: its CVSS vectors give no confidentiality or integrity impact and a high availability impact.

**CVSS says:** 7.5 HIGH, for both services.

**Vens says, for service A (internal dashboard, whose `notes` say it parses no CSV in production):**
```
Vector:   SL:9/M:1/O:0/S:4/ED:9/EE:1/A:9/ID:8/LC:2/LI:1/LAV:5/LAC:7/FD:1/RD:1/NC:2/PV:3
Severity: medium   (likelihood 5.13 MEDIUM, technical impact 3.75 MEDIUM: no data_subjects declared)
Score:    19.22
Why:      The model answers that reaching the parser takes full access to the
          host and that exploiting it is theoretical here. The CVSS vectors
          give a high availability impact, Loss of availability 5 on a
          secondary service (availability_requirement: medium), and floor
          confidentiality, integrity and privacy.
```

**Vens says, for service B (public checkout, parses uploaded CSVs, GDPR):**
```
Vector:   SL:9/M:4/O:9/S:9/ED:9/EE:5/A:9/ID:8/LC:2/LI:1/LAV:7/LAC:7/FD:7/RD:5/NC:2/PV:3
Severity: high     (likelihood 7.75 HIGH, impact 4.25 MEDIUM)
Score:    32.94
Why:      The model answers that the CSV upload is open to anonymous
          Internet users, so no access is needed. The CVSS vectors give an
          outage of the service's primary function, Loss of availability 7,
          so the CVE's worst technical loss is high, at which its declared
          business_criticality, high, states a significant effect on annual
          profit and a loss of goodwill.
```

Same CVE, same base score, two different risks. The model answered the questions; vens computed every level, the severity and the score.

---

## How vens rates a CVE

OWASP Risk Rating rates a vulnerability from 16 factors, each from 0 to 9. The model answers up to seven closed questions per CVE, never with a number; your `config.yaml`, the CVSS v3 vectors and fixed rules set the rest. vens then computes the severity, from OWASP's likelihood × impact matrix, and a score to sort CVEs within a severity. The factor table, the formulas and the matrix: **[How vens rates a CVE](../reference/scoring.md)**.

---

## What changed in v0.7.0

The changes to the rating now sit with the migration steps: **[What changed in v0.7.0](../reference/config-schema.md#what-changed-in-v070)**.

---

## Why scores go _down_ from CVSS

A CVE scored 7.5 can come out `low` or `medium` when:

- your `notes` say the exploit needs access an attacker lacks here, and the model answers Opportunity or Ease of exploit lower;
- a control set to `true` stands in its way, and the model answers Ease of exploit lower;
- the CVSS vectors give no confidentiality or integrity impact;
- your `data_sensitivity` is `low` or `medium`, or your `data_subjects` caps Privacy violation;
- your `business_criticality` declares a small worst case, or the CVE's worst technical loss is low.

vens checks none of what you declare and runs no reachability check. A rating is an input to your review: how well it matches real risk is not measured (see [Limitations](limitations.md)).

---

## Why scores go _up_ from CVSS

A CVE scored 5.3, "medium", can come out `high` or `critical` when:

- your `data_sensitivity` is `high` or `critical`;
- you declared GDPR or PCI-DSS, and the model judges a breach a high profile violation;
- your `business_criticality` declares a large worst case and the CVE's worst technical loss is high;
- you declared `exposure: internet` (Size 9) and `listener: present`, which the model reads;
- the model answers that many people's personal data could be disclosed, within your `data_subjects`.

---

## Before you use a rating

Describe the service as it runs (see **[Describe your system context](../guides/configuration.md)**), then read the model's answers for your top CVEs: the `--attest` claims, or `answers.json` under `--debug-dir`.

---

## When to be cautious

- A generic or sparse `config.yaml` gets generic answers.
- A field left out takes its fallback on every finding, as the **[config.yaml reference](../reference/config-schema.md)** states it; the run summary counts each use.
- Claiming a control that is absent (`waf`, `ddos_protection`, `segmentation`, `zero_trust`, `antivirus`) can lower ratings.
- For a CVE newer than the model, or a custom internal one, the answers rest on the scanner's text alone.

---

## So what do I do with CVSS?

Keep it. vens reads the CVSS v3 vectors, not the base score: their C, I and A metrics set three of the 16 factors. vens is _CVSS plus context_, not CVSS replaced.

---

## Next

- Put this into practice: **[Prioritize a CVE backlog](../guides/prioritize-cves.md)**
- The exact rules: **[How vens rates a CVE](../reference/scoring.md)**
