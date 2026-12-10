# config.yaml reference

**Who this is for:** anyone who needs to look up a field quickly.
**By the end of this page:** you know every field, its valid values, its default, and what it does to the rating.

For a narrative explanation of how to use these fields, see **[Describe your system context](../guides/configuration.md)**. For how the fields and the model's answers become a rating, see **[How vens rates a CVE](scoring.md)**.

This page describes schema 2, the format vens reads since v0.7.0. A file written for v0.6 or earlier is refused at load: see **[Migrating from vens v0.6](#migrating)**.

---

## Top-level structure

```text
schema_version: 2            # required

project:
  name: string               # required
  description: string        # optional

context:
  # required
  exposure: string
  data_sensitivity: string
  business_criticality: string

  # optional
  availability_requirement: string
  compliance_requirements: [string]
  listener: string
  data_subjects: string
  detection:
    network: string
    host: string
    application: string
  traceability: string
  controls: {...}
  notes: string
  audit_requirement: string  # moves no score
```

`data_subjects`, `detection` and `traceability` are optional, but each one left out takes the fallback its section states: vens warns at load, counts each use in the run summary, and `--strict` refuses the run. Declare them. See the **[fully declared file](#fully-declared-file)**.

---

## `schema_version`

Required since v0.7.0: the integer `2`, written plain. The version of this file's format. A file without it was written for vens v0.6 or earlier, which is schema 1, and is refused (E1); any other value is refused too (E2). See **[Load errors](#load-errors)**.

The version goes up only when a file valid today would change meaning or stop loading; a new optional field whose omission keeps today's behaviour, or a new value in a list, does not raise it. A field no factor reads any more stays in the schema, documented as moving nothing, as `audit_requirement` does, until the version goes up for another reason.

---

## `project`

| Field | Type | Required | Description |
|---|---|:---:|---|
| `project.name` | string | ✅ | Short identifier of the project or service. Shown to the model in every call, and logged when the config loads. |
| `project.description` | string | ❌ | Free-form one-line description. Shown to the model in every call. |

---

## `context` — required fields

### `context.exposure`

How the system is exposed to attackers. Every call shows the model the value, its meaning and the attacker group it names. vens sets Size from it.

| Value | Meaning | Size | Attacker group the questions name |
|---|---|---|---|
| `internal` | Corporate network only, no external access | 4 | intranet users |
| `private` | Requires VPN / authenticated tunnel | 6 | authenticated users |
| `internet` | Publicly accessible | 9 | anonymous Internet users |

### `context.data_sensitivity`

Type of data handled by the system. vens uses it to pick the column of Loss of confidentiality, which no question asks: vens reads it from the CVE's CVSS v3 vectors and crosses it with the column. The Motive and Privacy violation questions show this field, with its meaning.

| Value | Meaning | Loss of confidentiality column |
|---|---|---|
| `low` | Public data | non-sensitive |
| `medium` | Internal data, limited confidentiality | non-sensitive |
| `high` | PII, financial data, customer info | critical |
| `critical` | Secrets, PHI, payment card data | critical |

Loss of confidentiality, integrity and availability come from the worst value, `H` over `L` over `N`, that the CVE's usable CVSS v3 vectors give `C`, `I` and `A`, across every row and source of the scanner's report. A v3 vector is usable when its version is 3.0 or 3.1, it parses, any `CVSS:` prefix stating 3.0 or 3.1, and it gives `C`, `I` and `A` each once on `H`, `L` or `N`; any other, another 3.x version included, is refused whole and named by `--strict`. v2 and v4 vectors are not read.

Loss of availability is read in the column [`availability_requirement`](#contextavailability_requirement) picks.

| CVSS v3 | Loss of confidentiality, non-sensitive | Loss of confidentiality, critical | Loss of integrity | Loss of availability, secondary | Loss of availability, primary |
|---|---|---|---|---|---|
| `N` | 2 | 2 | 1 | 1 | 1 |
| `L` | 2 | 6 | 3 | 1 | 5 |
| `H` | 6 | 7 | 7 | 5 | 7 |
| no usable v3 vector | 9 | 9 | 9 | 9 | 9 |

No default is documented for a CVE with no usable v3 vector: the three take 9, the CVE adds one to the `cvss_v3_missing` counter, and `--strict` refuses the run.

### `context.business_criticality`

Choosing a value declares the worst an exploit of this service could cost the business, as OWASP's Financial damage and Reputation damage, at a low, a medium and a high worst technical loss. The CVE's worst technical loss is the highest of its Loss of confidentiality, integrity and availability, low under 3, medium from 3 to under 6, high from 6, and high with no usable CVSS v3 vector; it is not OWASP's technical impact, the average of four factors. vens sets both factors from the value; no question asks them. At a high worst technical loss the value is your worst case; the steps down to medium and low are vens's customization of OWASP's options, not calibrated against experts' ratings, in the direction OWASP gives: the business impact stems from the technical impact.

| Value | Meaning | What choosing it declares |
|---|---|---|
| `low` | Dev / test / sandbox | At a high worst technical loss, less than the cost to fix the vulnerability (FD 1) and minimal damage (RD 1); medium, less than the cost to fix the vulnerability (1) and minimal damage (1); low, less than the cost to fix the vulnerability (1) and minimal damage (1). |
| `medium` | Internal tools | At a high worst technical loss, a minor effect on annual profit (FD 3) and loss of major accounts (RD 4); medium, less than the cost to fix the vulnerability (1) and minimal damage (1); low, less than the cost to fix the vulnerability (1) and minimal damage (1). |
| `high` | Customer-facing, important operations | At a high worst technical loss, a significant effect on annual profit (FD 7) and loss of goodwill (RD 5); medium, a minor effect on annual profit (3) and loss of major accounts (4); low, less than the cost to fix the vulnerability (1) and minimal damage (1). |
| `critical` | Revenue-critical | At a high worst technical loss, bankruptcy (FD 9) and brand damage (RD 9); medium, a significant effect on annual profit (7) and loss of goodwill (5); low, a minor effect on annual profit (3) and loss of major accounts (4). |

The meaning is what the Motive question shows with the value; the declaration is never sent. Its words are OWASP's options: Financial damage, less than the cost to fix the vulnerability (1), a minor effect on annual profit (3), a significant effect on annual profit (7), bankruptcy (9); Reputation damage, minimal damage (1), loss of major accounts (4), loss of goodwill (5), brand damage (9). OWASP takes the business factors from "an asset classification guide and/or a business impact reference", and lets the tester change the options' scores, best by comparing the ratings with those of a team of experts; vens's steps down are such a change, and no such comparison has been made. Compliance is not part of the value: `compliance_requirements` declares it, for Non-compliance. One value sets both factors: a service whose financial and reputational consequences differ cannot declare them apart.

Since v0.7.0 the values are the same and their meaning is new: `critical` no longer says compliance-required, and each value declares the worst case vens rates on. Reconfirm yours: see **[Migrating from vens v0.6](#migrating)**.

---

## `context` — optional fields

### `context.availability_requirement`

Strictness of uptime requirements. vens reads it alone, and no call sends it, to pick the column of Loss of availability, which no question asks: vens reads it from the CVE's CVSS v3 vectors and crosses it with the column, OWASP's secondary or primary services (see the table under [`data_sensitivity`](#contextdata_sensitivity)).

| Value | Meaning | Loss of availability column |
|---|---|---|
| `low` | Best-effort uptime | secondary |
| `medium` | Business-hours SLA | secondary |
| `high` | 24/7 required | primary |
| `critical` | Zero downtime tolerance | primary |

No default is documented: left out, unset reads primary, and each CVE whose Loss of availability is read from a usable v3 vector adds one to the `availability_requirement_missing` counter. vens does not warn at load and `--strict` does not refuse it.

### `context.compliance_requirements`

List of compliance frameworks that apply. When the list holds at least one, the Non-compliance question names them, and the model picks how serious a violation exploiting the CVE would cause: a minor violation (2), a clear violation (5) or a high profile violation (7); `cannot_tell` reads as 7. When the list is empty or left out, Non-compliance is 2 and the question is not asked. A framework adds no fixed amount to the score.

**Supported values:**

```
PCI-DSS, HIPAA, GDPR, SOX, ISO27001, FedRAMP, NIST,
CCPA, SOC2, FISMA, ITAR, CMMC
```

Example:

```yaml
compliance_requirements:
  - "PCI-DSS"
  - "GDPR"
```

!!! warning
    Unknown framework names cause a **validation error** — Vens will refuse to start. Use the exact identifiers listed above.

### `context.listener`

New in v0.7.0. Does this deployment accept connections others open? Omitted, it reads `unknown`.

| Value | Meaning |
|---|---|
| `present` | this deployment accepts connections that other parties open: it listens on a port or socket, as a server or as a peer others connect to |
| `absent` | it accepts none: no listening port or socket, such as a batch job, a command-line tool, or a client that only opens connections |
| `unknown` | not stated |

`present` and `absent` are shown to the model in every call, with their meaning; `unknown` is not shown. No level reads it directly. Leaving it out is not a fallback: nothing warns or counts it.

### `context.data_subjects`

New in v0.7.0. How many distinct people's personal data this service can read: what it stores, what passes through it, and what it can fetch with its own access. A count belongs to the band whose interval holds it, and a count of 2 to 99 belongs to `hundreds`. Nothing is inferred from `data_sensitivity`. Declaring any band makes vens rate every finding on its business impact instead of its technical impact, which can move a severity up or down; with no framework in `compliance_requirements`, no finding rates critical unless `business_criticality` is `critical`.

| Value | People | Privacy violation at most |
|---|---|---|
| `none` | 0 | 3 |
| `one_individual` | 1 | 3 |
| `hundreds` | 2 to 999 | 5 |
| `thousands` | 1,000 to 999,999 | 7 |
| `millions` | 1,000,000 or more | 9 |

vens reads this field alone; no call sends it. The Privacy violation question asks the model for the band of people whose data an exploit could disclose, and the declared band caps that answer. With `none` or `one_individual`, Privacy violation is 3 and the question is not asked; so it is for a CVE whose usable CVSS v3 vectors give `C:N` (see [`data_sensitivity`](#contextdata_sensitivity)). A flagged CVE's adjustment asks confidentiality again from the flag's evidence, and `not_affected` lowers Privacy violation to 3.

vens takes the declared context as true, so a declared `data_subjects` is taken as the business information OWASP's rule asks for (`business_criticality` is required, and `compliance_requirements` left out means no framework applies), and vens rates every finding on its business impact, whatever band is declared. Each VEX vulnerability names the basis in its `vens:impact-basis` property (see **[The VEX document](generate.md#the-vex-document)**).

Left out, nothing caps the model's answer and every finding is rated on its technical impact: each CVE asked Privacy violation adds one to the `data_subjects_missing` counter, vens warns at load (W5), and `--strict` refuses the run.

### `context.detection`

New in v0.7.0. Declaring a channel's level states it for every instance of this service. Where only part of the service is covered, the level declared is the one that holds for all of it. Once `detection` is written, all three channels are required; `active_in_application` applies to `application` only.

| Field | Meaning |
|---|---|
| `network` | each attempt crossing the network to or from the service is recorded where it can be seen |
| `host` | process, file and privilege activity on the hosts that run the service is recorded |
| `application` | the service's own logs record each request or action an attempt would make |

| Value | Meaning | Intrusion detection |
|---|---|---|
| `not_logged` | nothing is recorded | 9 |
| `logged` | recorded, and nobody reviews it | 8 |
| `logged_and_reviewed` | recorded and reviewed, by people or by alerts that people act on | 3 |
| `active_in_application` | the service itself detects attacks and acts on them | 1 |

vens reads this field alone; no call sends it. When the channels are declared at different levels, the Intrusion detection question asks where an attempt would show (network, host, application, one or more), and Intrusion detection is the lowest level declared among the channels chosen. `cannot_tell` reads as the highest of the three. When all three are declared at the same level, Intrusion detection is that level and the question is not asked.

Left out, every channel counts as `not_logged`: Intrusion detection is 9 on every finding, each CVE adds one to the `detection_undeclared` counter, vens warns at load (W2 or W4), and `--strict` refuses the run. The `ids`, `siem` and `edr` controls give no credit.

### `context.traceability`

New in v0.7.0. What is in place, not what is required. Records kept in front of the service count when they cover every request to it (a gateway or proxy log). The value declared must hold across the whole service: where only part of it records this, declare the weaker value.

| Value | Meaning |
|---|---|
| `none` | nothing records the requests the service receives or who made them |
| `per_request` | each request is recorded with its time and origin (source address, client), not with the individual who made it |
| `per_individual` | as `per_request`, and each action of an authenticated user is recorded with that user's identity |

vens reads this field alone; no call sends it. The Loss of accountability question asks, as two separate facts, whether the attacker must authenticate and whether the exploit lets them act as someone else or tamper with the records, not whether records exist; vens crosses the answer with this field:

| Answer to the Loss of accountability question | `none` | `per_request` | `per_individual` |
|---|---|---|---|
| `identified` | 7 | 7 | 1 |
| `unidentified` | 9 | 7 | 7 |
| `defeats_attribution` | 9 | 9 | 9 |

`identified` (no accountability loss: the attacker must authenticate under an identity of their own, and the exploit leaves the records intact; not having to authenticate never counts) takes the lowest level the column gives. `cannot_tell` reads as `defeats_attribution`. Left out, vens uses the `none` column: each CVE adds one to the `traceability_missing` counter, vens warns at load (W1 or W3), and `--strict` refuses the run.

### `context.controls`

Security controls currently active in production. All fields are booleans, default `false`.

`waf`, `ddos_protection`, `segmentation`, `zero_trust` and `antivirus`, when `true`, are shown with their scope to the Ease of exploit question only. The model judges whether the control stands in the way of this exploit in this deployment; vens applies no fixed reduction.

Since v0.7.0, `ids`, `siem` and `edr` move no score and no call sends them: a tool being present says neither that an attempt on this service is recorded nor that someone reviews it. Declare [`detection`](#contextdetection) instead. They still load, so existing files keep working, until a future schema version removes them ([#427](https://github.com/venslabs/vens/issues/427)). Set to `true` while `detection` is left out, they get a warning at load (W2).

| Field | Description | Scope |
|---|---|---|
| `waf` | Web Application Firewall | SQL injection, XSS, path traversal |
| `ddos_protection` | DDoS mitigation (CloudFlare, AWS Shield…) | Availability / DoS CVEs |
| `segmentation` | Network micro-segmentation | Lateral movement |
| `zero_trust` | Zero-trust architecture | Authentication bypass, lateral movement |
| `antivirus` | Traditional AV / anti-malware | Known malware signatures |
| `ids` | Intrusion Detection System | none, moves no score |
| `siem` | SIEM collecting and alerting on logs | none, moves no score |
| `edr` | Endpoint Detection & Response | none, moves no score |

Example:

```yaml
controls:
  waf: true
  segmentation: true
```

!!! warning
    Only set controls to `true` when they are actually operational. For the five controls the Ease of exploit question shows (`waf`, `ddos_protection`, `segmentation`, `zero_trust`, `antivirus`), claiming one as present when it is absent can lower ratings through the model's answer.

### `context.notes`

Free-form multi-line string. Anything an engineer would share in a threat modeling session: architecture, deployment environment, authentication, data flow, known threat model assumptions.

```yaml
notes: |
  FastAPI on Python 3.11-slim. PostgreSQL on RDS in private subnet.
  SSL terminated at ALB. Rate limiting via API Gateway. Container
  runs as non-root. Secrets from AWS Secrets Manager.
```

Shown to the model in every call, with the rest of the deployment. vens does not handle reachability: no question asks whether a CVE is reachable and vens publishes no VEX status, so a verdict written here reaches the rating only through the model's other answers.

### `context.audit_requirement`

Since v0.7.0, moves no score and no call sends it. It states a requirement, not what is in place: Loss of accountability reads [`traceability`](#contexttraceability) instead. The key still loads, so existing files keep working, until a future schema version removes it ([#427](https://github.com/venslabs/vens/issues/427)). Set while `traceability` is left out, it gets a warning at load (W1).

| Value | Meaning |
|---|---|
| `low` | Basic logging |
| `medium` | Audit trail required |
| `high` | Forensic-grade, immutable logging |

---

## Load errors and warnings { #load-errors }

vens reads the file before it sets up the LLM provider. Values are normalized to lowercase. An error stops the run with exit code 1, before any LLM call:

```text
failed to load config file "config.yaml": <message>
```

The file is refused when:

- it is empty, holds more than one YAML document, or is not a mapping;
- `project.name` is empty;
- `context.exposure`, `context.data_sensitivity` or `context.business_criticality` is missing or not one of its values;
- an optional field has a value off its list, or `compliance_requirements` names an unknown framework;
- one of E1 to E5 below applies. vens checks `schema_version` first, so a file written for another schema gets E1 or E2 and no other error.

E1 to E5 and W1 to W5 are labels on this page; the messages do not print them.

### E1: no schema_version

```text
config.yaml has no schema_version: it was written for vens v0.6 or earlier (schema 1). This vens reads schema 2, which scores each OWASP factor on its own: audit_requirement and controls ids/siem/edr no longer move any score, listener, data_subjects, detection and traceability are new, and business_criticality keeps its values with a new meaning, the worst Financial damage and Reputation damage an exploit could cost: reconfirm yours. Read https://venslabs.github.io/vens/reference/config-schema/#migrating, then add `schema_version: 2` at the top of the file.
```

### E2: schema_version other than 2

For `1`:

```text
schema_version 1 is not supported: this vens reads schema 2 only, in which business_criticality keeps its values with a new meaning, the worst Financial damage and Reputation damage an exploit could cost: reconfirm yours. Read https://venslabs.github.io/vens/reference/config-schema/#migrating, then set `schema_version: 2`.
```

For a plain integer above 2, such as `3`:

```text
schema_version 3 is not supported: this vens reads schema 2; the file needs a newer vens.
```

For anything else: `0`, a negative number, a string such as `"2"`, a float such as `2.0`, a hex or signed form such as `0x2` or `+2`, a tag, or no value:

```text
schema_version must be the integer 2, got "2"
```

### E3: unknown key

A key that schema 2 does not have, with its line and where it sits. A misspelled key is refused rather than ignored; for `tracability:` written on line 10 of the file:

```text
config.yaml line 10: unknown key `tracability` under context
```

A key outside `project` and `context` reads `at the top level` instead of `under context`. `reachability:` is one: vens reads no reachability declaration.

### E4: listener, data_subjects or traceability

A value off the list:

```text
context.traceability must be one of [none per_request per_individual], got "full"
```

The key written with no value, or for `listener` a value that is blank:

```text
context.listener has no value: write one of [present absent unknown] or remove the key
```

A list or a mapping instead of one value:

```text
context.data_subjects must be a single value, one of [none one_individual hundreds thousands millions]
```

### E5: detection

Written with no value or as `{}`:

```text
context.detection has no channels: declare network, host and application, or remove the key
```

Written as a single value or a list:

```text
context.detection must be a mapping of network, host and application
```

A channel missing, each one named:

```text
context.detection.host is required once context.detection is present (values: [not_logged logged logged_and_reviewed]); context.detection.application is required once context.detection is present (values: [not_logged logged logged_and_reviewed active_in_application])
```

`active_in_application` on `network` or `host`:

```text
context.detection.network: active_in_application applies to application only
```

A channel's value off its list, or a channel written as a list or a mapping, gets E4's form for `context.detection.network`, `host` or `application`.

### Warnings

A warning does not stop the run. vens logs it at load, before any LLM call, at the default log level. Each field left out gets one warning, which says what its fallback does.

**W1**: `audit_requirement` set, `traceability` left out.

```text
context.audit_requirement no longer moves any score, and context.traceability is not declared: Loss of accountability uses its `none` column, 7 when the attacker must authenticate and cannot act as someone else or tamper with the records, 9 otherwise.
```

**W2**: `ids`, `siem` or `edr` set to `true`, `detection` left out.

```text
controls ids/siem/edr give no detection credit, and context.detection is not declared: every channel counts as not logged, so Intrusion detection is 9 on every finding.
```

**W3**: `traceability` and `audit_requirement` both left out.

```text
context.traceability is not declared: Loss of accountability uses its `none` column, 7 or 9 on every finding.
```

**W4**: `detection` left out, and none of `ids`, `siem` or `edr` set to `true`.

```text
context.detection is not declared: every channel counts as not logged, so Intrusion detection is 9 on every finding.
```

**W5**: `data_subjects` left out.

```text
context.data_subjects is not declared: Privacy violation has no cap, so the model's band stands wherever Privacy violation is asked, and every finding is rated on its technical impact. Declared, it is taken as the business information OWASP's rule asks for, and every finding is rated on its business impact instead, which can move a severity up or down; with no framework in compliance_requirements, no finding rates critical unless business_criticality is critical.
```

Nothing warns when `listener` is left out.

---

## Fully declared file

Every field that has a fallback is declared, so this file loads with no warning and passes the config check of `--strict`. The values describe one example service; declare yours.

```yaml
schema_version: 2

project:
  name: "payments-api"
  description: "Customer-facing payment API"

context:
  exposure: "internet"
  data_sensitivity: "critical"
  business_criticality: "critical"
  availability_requirement: "high"
  compliance_requirements: ["PCI-DSS", "GDPR"]
  listener: "present"
  data_subjects: "thousands"
  detection:
    network: "logged"
    host: "not_logged"
    application: "logged_and_reviewed"
  traceability: "per_individual"
  controls:
    waf: true
    segmentation: true
  notes: |
    Go service behind a load balancer that terminates TLS.
    PostgreSQL in a private subnet. Card numbers are tokenized by the
    payment provider and never stored.
```

`--strict` can still fail on the scan itself: see **[vens generate](generate.md#-strict)**.

---

## Minimal valid file

```yaml
schema_version: 2

project:
  name: "my-service"

context:
  exposure: "private"
  data_sensitivity: "medium"
  business_criticality: "medium"
```

It loads with three warnings (W3, W4, W5), and `--strict` refuses it.

---

## Migrating from vens v0.6 { #migrating }

vens v0.7.0 reads schema 2 only. A file without `schema_version` is refused with E1, and `schema_version: 1` with E2. Every key of schema 1 keeps its name, its values and its validation; `business_criticality` keeps its values with a new meaning.

1. Upgrade every runner that reads the file first, CI included: vens v0.6 and earlier load a schema-2 file without an error and score it the old way.
2. Add `schema_version: 2` at the top of the file.
3. Reconfirm `business_criticality` against what each value now declares, the worst an exploit of the service could cost as Financial damage and Reputation damage (see [its table](#contextbusiness_criticality)): vens sets both factors from it. `critical` no longer means compliance-required; frameworks go in `compliance_requirements`.
4. Declare `traceability`, `detection` and `data_subjects` for what is in place. vens does not derive them from `audit_requirement` or `controls`: a logging requirement is not a record, and an IDS or a SIEM does not show that this service's attempts are recorded.
5. Set `listener: absent` for a job or a client that accepts no connection, `present` for a service that does.
6. Run once and read the warnings. Fix any key refused as unknown (E3): schema 1 ignored a misspelled key, so `compliance_requirement:` (singular) used to drop your frameworks without a word.

What each schema-1 key does once `schema_version: 2` is added and nothing else:

| Schema-1 key | Under schema 2 | What to do |
|---|---|---|
| `project.name`, `project.description`, `notes` | shown to the model in every call | nothing |
| `exposure` | sets Size and the attacker group every question names | nothing |
| `data_sensitivity` | picks the column in which Loss of confidentiality is read from the CVSS v3 vectors; shown to the Motive and Privacy violation questions | nothing |
| `business_criticality` | same values, new meaning: each declares the worst Financial damage and Reputation damage an exploit could cost, which vens sets at the CVE's worst technical loss; shown to the Motive question | reconfirm the value against its declaration |
| `availability_requirement` | picks the column in which Loss of availability is read from the CVSS v3 vectors: `low` and `medium` secondary services, `high` and `critical` primary | nothing |
| `compliance_requirements` | Non-compliance is asked only when the list is not empty; no fixed amount is added | nothing |
| `audit_requirement` | moves no score; W1 while `traceability` is left out | declare `traceability` for what is recorded, not what is required: `audit_requirement: high` does not mean `per_individual` |
| `controls.waf`, `ddos_protection`, `segmentation`, `zero_trust`, `antivirus` | shown with their scope to the Ease of exploit question | nothing |
| `controls.ids`, `siem`, `edr` | move no score; W2 while `detection` is left out | declare `detection`, channel by channel |
| `listener` (new) | left out, reads `unknown` and is not shown | `present` or `absent` |
| `data_subjects` (new) | left out, nothing caps Privacy violation and every finding is rated on its technical impact; W5 | declare the band |
| `detection` (new) | left out, Intrusion detection is 9 on every finding; W2 or W4 | declare the three channels |
| `traceability` (new) | left out, Loss of accountability takes the `none` column, 7 or 9; W1 or W3 | declare it |

Declaring the worst case (`traceability: none`, every channel `not_logged`, `data_subjects: millions`) gives the same levels as leaving the field out, without the warning or the counter, and passes the config check of `--strict`. Declaring `data_subjects` also moves every rating from the technical to the business impact.

Expect ratings to change with v0.7.0, whatever the file declares: see **[What changed in v0.7.0](#what-changed-in-v070)**.

!!! warning "Upgrade every runner first"
    vens v0.6 and earlier ignore unknown keys, so they load a schema-2 file without an error and score it the old way. Upgrade every runner that reads the file, CI included, before you migrate it.

### What changed in v0.7.0

This explains the mechanism; it is not a measurement of accuracy.

| | Up to v0.6 | Since v0.7.0 |
|---|---|---|
| What the model returns | four numbers from 0 to 9 per CVE: threat agent, vulnerability, technical impact, business impact | one named answer per question, from a closed list; never a number |
| Calls | one call per batch of CVEs | one call per question per batch, at most 7 questions per CVE, and one adjustment call per flagged CVE with a field left to ask |
| The 16 levels in the vector | each of the four numbers repeated over its group's four factors | 4 set by vens, 3 from the CVSS v3 vectors, 2 from `business_criticality` at the CVE's worst technical loss, 4 read from an answer, 3 from an answer combined with a declared field |
| `business_criticality` | shown to the model | declares the worst Financial damage and Reputation damage an exploit could cost, which vens reads at the CVE's worst technical loss; shown to Motive. `critical` no longer says compliance-required |
| Impact | the average of the technical and the business impact | the business impact with `data_subjects` declared, the technical impact without |
| Severity | bands of the score: 0–4 `info`, 5–19 `low`, 20–39 `medium`, 40–59 `high`, 60–81 `critical` | OWASP's matrix of the likelihood and impact levels; never `info` |
| Score | likelihood × impact | the same product, which no longer sets the severity |
| Compliance frameworks | the model was told to add 2 for a compliance violation | the Non-compliance question names them and the model judges the violation |
| `audit_requirement`, `ids`, `siem`, `edr` | shown to the model | move no score; `traceability` and `detection` replace them |

Expect ratings to change, whatever your `config.yaml` declares. Your file also needs `schema_version: 2`: see the steps above.

---

## See also

- **[Describe your system context](../guides/configuration.md)** — guided walkthrough
- **[vens generate](generate.md)** — the command that consumes this file
- **[vens init](init.md)** — writes a schema-2 file from your answers
