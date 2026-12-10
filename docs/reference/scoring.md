# How vens rates a CVE

**Who this is for:** anyone who needs the exact rule behind a rating: where each of the 16 factors comes from, and how the severity and the score are computed.
**By the end of this page:** you can recompute any rating vens publishes from its vector and its impact basis.

These are the rules of vens v0.7.0, which a VEX marks with `vens:rating-policy` `2` in its metadata. Why a rating differs from the CVSS base score, with a worked example, is on **[CVSS vs OWASP contextual](../concepts/cvss-vs-owasp.md)**.

---

## Where each factor comes from

OWASP's Risk Rating Methodology rates a vulnerability from 16 factors, each with a few named levels from 0 to 9. vens sets each factor in one of five ways:

1. **Set by vens (4 factors).** Skill level is 9 for every finding: no field declares the attackers' skill, so vens takes OWASP's worst-case threat agent. Ease of discovery and Awareness are 9 for every finding: each finding is a published CVE that a scanner matched, so vens takes OWASP's worst case for them. Size comes from your declared `exposure`.
2. **Read from the CVSS v3 vectors (3 factors).** Loss of confidentiality, integrity and availability come from the worst value, `H` over `L` over `N`, that the CVE's usable CVSS v3 vectors give `C`, `I` and `A`, across every row and source of the scanner's report; confidentiality is crossed with `data_sensitivity`, availability with `availability_requirement`, unset reading primary. No question asks them. A CVE with no usable v3 vector takes 9 for each, counted as `cvss_v3_missing` and marked `missing-cvss-v3-fallback` in the VEX. The impact levels supplied by the missing-input rule are fail-safe gate values, not evidence of relative impact or urgency; on the business impact basis (below), they reach the severity only through Financial damage and Reputation damage, which then take your declared worst case.
3. **Read from your declared `business_criticality` (2 factors).** Financial damage and Reputation damage are not asked: each value of `business_criticality` declares the worst an exploit of the service could cost, and vens reads that declaration at the CVE's worst technical loss (below).
4. **Read from the model's answer (4 factors).** The model gets one question per call, about a batch of CVEs, and picks one named answer from a closed list that always includes `cannot_tell`. vens maps the answer to the factor's level; `cannot_tell` maps to the worst case and is counted.
5. **An answer combined with a declared field (3 factors).** vens crosses the model's answer with a field of `config.yaml` the question does not show: Intrusion detection with `detection`, Loss of accountability with `traceability`, Privacy violation with `data_subjects`.

Privacy violation also has a CVSS floor: when the CVE's usable CVSS v3 vectors give `C:N`, vens asks no question and sets it to 3.

vens does not handle reachability. No question asks whether a CVE is reachable, no level is set from it and no severity capped, and vens publishes no VEX status: a CVE whose vulnerable code never runs keeps the rating its answers give. On Loss of accountability, `identified`, its no accountability loss, takes the lowest level your `traceability` gives: it is an answer, not `cannot_tell`, which says only that the facts given do not decide and takes the worst case.

A description is a prerequisite of three answers: when no row of the scanner's report describes the CVE, a title alone included, vens does not ask Motive, Opportunity and Ease of exploit, and sets each to its worst level, 9, counted as `cannot_tell`.

A question is asked only when the factor's contract requires it: at most 7 questions per CVE. A CVE whose description says it is disputed or not a security issue, or that the scanner rates low while NVD rates it high or critical, is flagged: it gets one more call, the adjustment, when it has a field left to ask. It can lower Opportunity (not for a CVE with no description) and, asking whether confidentiality can be affected at all, Privacy violation (when it was asked), which `not_affected` lowers to its floor; it never raises a level and moves no technical impact.

## Factor by factor

| Factor | Group | Way | What sets the level |
|---|---|---|---|
| Skill level (SL) | likelihood | set by vens | always 9 |
| Motive (M) | likelihood | answer | the reward an exploit brings; shows `business_criticality` and `data_sensitivity`; 9, not asked, when the CVE has no description |
| Opportunity (O) | likelihood | answer | the access or resources an exploit needs; shows the CVSS AV, AT, PR and UI metrics; 9, not asked, when the CVE has no description |
| Size (S) | likelihood | set by vens | `exposure`: `internal` 4, `private` 6, `internet` 9 |
| Ease of discovery (ED) | likelihood | set by vens | always 9 |
| Ease of exploit (EE) | likelihood | answer | how easy the exploit is here; shows the CVSS AC, AT, PR and UI metrics and five of the controls, when set to `true`; 9, not asked, when the CVE has no description |
| Awareness (A) | likelihood | set by vens | always 9 |
| Intrusion detection (ID) | likelihood | answer and `detection` | the lowest declared level among the channels the model picks; 9 when `detection` is left out |
| Loss of confidentiality (LC) | technical impact | CVSS v3 and `data_sensitivity` | the worst `C`: `N` 2; `L` 2, or 6 on high or critical data; `H` 6, or 7; 9 with no usable v3 vector |
| Loss of integrity (LI) | technical impact | CVSS v3 | the worst `I`: `N` 1, `L` 3, `H` 7; 9 with no usable v3 vector |
| Loss of availability (LAV) | technical impact | CVSS v3 and `availability_requirement` | the worst `A`: `N` 1; `L` 1, or 5 on primary services (high, critical or unset); `H` 5, or 7; 9 with no usable v3 vector |
| Loss of accountability (LAC) | technical impact | answer and `traceability` | whether the attacker must authenticate, and, apart, whether the exploit defeats attribution, crossed with what is recorded |
| Financial damage (FD) | business impact | `business_criticality` and the worst technical loss | what the declared value states at the worst technical loss: the band of the highest of LC, LI and LAV, high with no usable v3 vector |
| Reputation damage (RD) | business impact | `business_criticality` and the worst technical loss | the same |
| Non-compliance (NC) | business impact | answer | how serious a violation of the declared frameworks; 2, not asked, when none is declared |
| Privacy violation (PV) | business impact | answer and `data_subjects` | how many people's data could be disclosed, capped by the declared band; 3, not asked, when the usable v3 vectors give `C:N` or `data_subjects` is `none` or `one_individual` |

Each field's effect is in the **[config.yaml reference](config-schema.md)**.

## Financial damage and Reputation damage

OWASP says "The business impact stems from the technical impact", and leaves what is important to the business to the business itself. `business_criticality` is that classification: each value declares, in OWASP's options, the worst Financial damage and Reputation damage an exploit of the service could cost at a low, a medium and a high worst technical loss (its **[declarations](config-schema.md#contextbusiness_criticality)**). vens reads it at the CVE's worst technical loss, the band of the highest of its Loss of confidentiality, integrity and availability: under 3 low, 3 to under 6 medium, 6 and up high, and high with no usable CVSS v3 vector. It is not the technical impact below, the average of four factors.

| `business_criticality` | Financial damage at a low / medium / high worst technical loss | Reputation damage at a low / medium / high worst technical loss |
|---|---|---|
| `low` | 1 / 1 / 1 | 1 / 1 / 1 |
| `medium` | 1 / 1 / 3 | 1 / 1 / 4 |
| `high` | 1 / 3 / 7 | 1 / 4 / 5 |
| `critical` | 3 / 7 / 9 | 4 / 5 / 9 |

The high column is your declared worst case. The steps down to medium and low are vens's customization of OWASP's options, which OWASP allows and would tune against ratings by a team of experts; no such comparison has been made, so they are not calibrated. Their direction follows OWASP's sentence above: a smaller worst technical loss never states a larger cost.

What follows from it:

- `notes` and the CVE's description no longer reach Financial damage or Reputation damage: the value you choose is the only lever.
- One value sets both factors: a service whose financial and reputational consequences differ cannot declare them apart.
- With no compliance framework declared, Non-compliance is 2, and a HIGH business impact needs `critical`, a high worst technical loss and `data_subjects` of `hundreds` or more.
- A `high` service with no framework tops out at a business impact of 5.75, MEDIUM: (7 + 5 + 2 + 9) / 4.
- A `low` service never reaches a HIGH business impact.
- On a `critical` service, a `C:H` CVE gets Financial damage 9 and Reputation damage 9 even on public data: OWASP rates extensive non-sensitive data disclosed 6, so the worst technical loss is high.
- A CVE with no usable CVSS v3 vector counts as a high worst technical loss, so on the business basis it takes the declared worst case.
- Motive is shown `business_criticality` with its meaning, and `critical` no longer says compliance-required. On a `critical` service the Motive request differs from the one earlier builds sent, so answers recorded with them replay exactly for the impact, not for Motive.

Some declarations keep every finding in one business impact band, whatever the CVE, its CVSS vectors and the model's answers:

- `business_criticality: low`, with no framework in `compliance_requirements` and `data_subjects` of `none`, `one_individual`, `hundreds` or `thousands`: always LOW, and exactly 1.75, (1 + 1 + 2 + 3) / 4, with `none` or `one_individual`.
- `business_criticality: critical`, with no framework in `compliance_requirements` and `data_subjects` of `none` or `one_individual`: always MEDIUM, from 3 to 5.75.

With these declarations a finding's severity moves with its likelihood alone; the likelihood, which the model's answers on each CVE move, still separates the findings of the deployment. This is v0.7.0's "less spread inside one deployment" trade-off ([#340](https://github.com/venslabs/vens/issues/340)).

## The severity

From the 16 levels, vens computes, in Go:

```
Likelihood       = average of SL, M, O, S, ED, EE, A, ID
Technical impact = average of LC, LI, LAV, LAC
Business impact  = average of FD, RD, NC, PV
Impact           = the business impact if data_subjects is declared, the technical impact if not
Severity         = OWASP's matrix of the likelihood level and the impact level
Score            = Likelihood × Impact
```

A value below 3 is LOW, 3 to under 6 MEDIUM, 6 and up HIGH. The severity is OWASP's matrix:

| Likelihood \ Impact | LOW | MEDIUM | HIGH |
|---|---|---|---|
| **HIGH** | `medium` | `high` | `critical` |
| **MEDIUM** | `low` | `medium` | `high` |
| **LOW** | `info` | `low` | `medium` |

With Skill level, Ease of discovery and Awareness at 9, the likelihood never falls below 4.25, so it is never LOW and `info` never occurs: a `low` severity needs a LOW impact.

`info` is OWASP's Note. With `detection` left out, Intrusion detection is 9 and the floor is 5.25.

## The impact basis

OWASP rates on the business impact when the assessor has good business impact information; with no information about the business, the technical impact is the next best thing. vens takes your declared context as true, so a declared `data_subjects` is taken as the business information OWASP's rule asks for (`business_criticality` is required, and `compliance_requirements` left out means no framework applies), and vens rates every finding on its business impact; without it, on its technical impact. Each VEX vulnerability names the impact in its `vens:impact-basis` property, `business` or `technical`. A tool that recomputes the severity from the vector alone must read that property, or it can disagree with vens: see **[Limitations](../concepts/limitations.md)**.

Nothing checks that declaration. On the business basis, a business impact lower than the technical impact can lower the severity: it does when it falls in a lower band, as on OWASP's own worked example, High on the technical impact and Low on the business impact; in the same band it lowers the score alone. Dependency-Track 5.1 does not read `vens:impact-basis`.

## The score

The score is a vens extension: OWASP's method stops at the severity. It is likelihood × impact, each from 0 to 9, so it lies on a 0 to 81 scale, and it is published in `ratings[].score` to sort CVEs within a severity. The severity does not come from the score: a `high` can score lower than a `medium`, so sort by severity first.

## What the VEX carries

The VEX carries, per CVE, `ratings[].method` `OWASP`, the 16 levels in `ratings[].vector`, the severity, the score and the `vens:impact-basis` property. Anyone can recompute the severity and the score from the vector and that property.

Full OWASP methodology: [owasp.org/www-community/OWASP_Risk_Rating_Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology).

---

## See also

- **[CVSS vs OWASP contextual](../concepts/cvss-vs-owasp.md)**: why a rating moves away from the CVSS base score, with a worked example
- **[config.yaml reference](config-schema.md)**: every field, its values and its effect
- **[Limitations](../concepts/limitations.md)**: what these rules do not guarantee
