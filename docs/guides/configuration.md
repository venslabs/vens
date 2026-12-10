# Describe your system context

Every rating is computed from `config.yaml`, and vens applies what you declare, true or not: write what holds today, for the whole service.

---

## The 30-second version

A minimal, valid `config.yaml`:

```yaml
schema_version: 2

project:
  name: "my-service"

context:
  exposure: "internet"
  data_sensitivity: "high"
  business_criticality: "high"
```

It runs with three warnings: `traceability`, `detection` and `data_subjects` are left out, so vens uses their fallbacks, and `--strict` refuses it. Declare them [next](#what-is-in-place-traceability-detection-data_subjects), or let [`vens init`](../reference/init.md) ask you.

---

## The mental model

Some fields are shown to the model and can move its answers; others, such as `detection`, vens reads alone and applies as declared: see [How vens rates a CVE](../concepts/cvss-vs-owasp.md#how-vens-rates-a-cve).

---

## The three required fields

### `exposure` — who can reach this system?

`internet` if a stranger on the internet can send it packets, `private` behind a VPN or an authenticated tunnel, `internal` on the corporate network only ([values](../reference/config-schema.md#contextexposure)).

### `data_sensitivity` — what data does it handle?

The worst that leaks if the service is fully compromised: public data is `low`, internal data `medium`, PII, financial or customer data `high`, secrets, PHI or card data `critical` ([values](../reference/config-schema.md#contextdata_sensitivity)).

### `business_criticality` — what could an exploit cost the business?

Each value declares the worst Financial damage and Reputation damage an exploit could cost ([table](../reference/config-schema.md#contextbusiness_criticality)). A breach that could bankrupt the business or damage the brand is `critical`. Since v0.7.0 that no longer means compliance-required: reconfirm yours.

---

## What is in place: traceability, detection, data_subjects

Left out, each takes a fallback and vens warns at load: Loss of accountability from its `none` column, Intrusion detection at 9 on every finding, no cap on Privacy violation. The model never sees these fields: declare what is in place across the whole service, not what a policy requires.

### `traceability` — does the service record who did what?

`per_request` records each request's time and origin, `per_individual` also each user action with the user's identity, `none` neither. A gateway log counts if it covers every request ([values](../reference/config-schema.md#contexttraceability)).

### `detection` — what records an attack attempt, channel by channel?

Declare the three channels, `network`, `host` and `application`, or none. `logged` means nobody reviews the records; `logged_and_reviewed`, people do, or act on their alerts. An IDS or a SIEM under `controls` gives no credit ([values](../reference/config-schema.md#contextdetection)).

### `data_subjects` — how many people's personal data can it read?

The band, `none` to `millions`, of people whose data the service stores, sees pass through or can fetch. It caps Privacy violation, and declaring it rates every finding on its business impact ([values](../reference/config-schema.md#contextdata_subjects)).

### `listener` — does it accept connections?

`present` for a service others connect to, `absent` for a batch job, a command-line tool or a client. Left out, it reads `unknown` and nothing warns ([values](../reference/config-schema.md#contextlistener)).

---

## Optional fields worth adding

### `compliance_requirements`

The frameworks that apply, named in the Non-compliance question. An unknown name is refused: see the [supported values](../reference/config-schema.md#contextcompliance_requirements).

### `availability_requirement`

Your uptime target, `low` to `critical`, which sets how much the CVSS availability loss weighs. Left out, it weighs as for `high`, and nothing warns ([values](../reference/config-schema.md#contextavailability_requirement)).

### `controls` — what defenses are already in place?

Only what is active in production. Five are shown to the model with their scope; a WAF's is SQL injection, XSS and path traversal, not a logic flaw. `ids`, `siem` and `edr` move no score ([scopes](../reference/config-schema.md#contextcontrols)).

### `notes` — free-form context

What an engineer would say in a threat-modeling session. Every question shows it, and a cloud provider gets it verbatim: keep secrets and personal data out ([Privacy and data flow](../concepts/privacy-and-data-flow.md)). A note that a CVE is unreachable sets no VEX status: vens does not handle reachability.

---

## A complete, production-ready example

```yaml
schema_version: 2

project:
  name: "checkout-api"

context:
  exposure: "internet"
  data_sensitivity: "critical"
  business_criticality: "critical"
  availability_requirement: "high"

  compliance_requirements:
    - "PCI-DSS"
    - "GDPR"

  listener: "present"
  data_subjects: "millions"
  detection:
    network: "logged_and_reviewed"
    host: "logged"
    application: "logged_and_reviewed"
  traceability: "per_individual"

  controls:
    waf: true
    ddos_protection: true
    segmentation: true

  notes: |
    Behind an AWS ALB and WAF. PostgreSQL in a private subnet.
    Card numbers are tokenized by the payment provider, never stored.
```

---

## Anti-patterns

- **One config for every service.** A dev API and a production checkout do not share a context.
- **Controls set to `true` just in case.** A control claimed but absent can lower ratings.
- **What a policy requires.** Required audit logs, or a SIEM bought last quarter, do not make this service's attempts recorded and reviewed.
- **Fallback fields left out.** If the worst case is true, declare it (`traceability: none`, every channel `not_logged`, `data_subjects: millions`): the same levels, no warning, and `data_subjects` moves every finding to its business impact.
- **Empty `notes` on a complex system.** The model judges your architecture from the other fields alone.
- **`internet` for everything.** An internal service declared `internal` gets a lower Size.

---

## Managing multiple services

One `config.yaml` per service, in its repository, often as `.vens/config.yaml`, and one SBOM serial per service ([`--sbom-serial-number`](../reference/generate.md#-sbom-serial-number-urnuuid)). For shared defaults, keep a template per tier that services copy.

## Governing your context file

A wrong value changes the ratings without a word. Review the file like code, with a `CODEOWNERS` entry on `.vens/config.yaml`; let CI read only the committed file; its Git history records what vens knew at each scan.

---

## Next

- Every field: **[config.yaml reference](../reference/config-schema.md)**
- What is sent to the model: **[Privacy and data flow](../concepts/privacy-and-data-flow.md)**
