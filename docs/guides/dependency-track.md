# Send the scores to Dependency-Track

This guide puts the vens ratings on the findings of a [Dependency-Track](https://dependencytrack.org/) project.

!!! warning "Two prerequisites"
    **Dependency-Track 5.1.0 or later.** Applying an OWASP rating from a VEX import landed in [5.1.0](https://github.com/DependencyTrack/dependency-track/pull/6210). Earlier versions ingest the file and ignore the ratings.

    **Its Trivy analyzer, enabled,** so both sides share one vulnerability database and the CVE sets line up. Dependency-Track has no Grype analyzer: this is the only supported pairing.

![The VEX feeds the CI gate and Dependency-Track: the same CVE rates medium in the internal context and high in the internet-facing one](../assets/vex-consumers.svg)

---

## What this does, and what it does not

On import, Dependency-Track copies the OWASP vector and score of the VEX's `ratings` onto the matching findings and logs the change in their audit trail. It matches on the vulnerability id alone and only annotates findings that already exist.

The rating is stored per finding, so the same CVE on the same component can carry a different score in two projects, one internet-facing and one not.

---

## Before you start

```bash
export DT_URL=https://dtrack.example.com
export DT_API_KEY=...                        # allowed to create projects and upload BOMs
export TRIVY_URL=http://trivy.internal:4954  # reachable from Dependency-Track and from your CI
export TRIVY_TOKEN=...                       # you pick it, both sides use it
```

---

## Step 1 — Point Dependency-Track at a Trivy server

Once per instance, run Trivy in server mode where your instance can reach it:

```bash
trivy server --listen 0.0.0.0:4954 --token "$TRIVY_TOKEN"
```

Store the token, then enable the analyzer, under Administration in the UI or over the API:

```bash
curl -X POST "$DT_URL/api/v2/secrets" \
  -H "X-Api-Key: $DT_API_KEY" -H "Content-Type: application/json" \
  -d "{\"name\":\"trivy-token\",\"value\":\"$TRIVY_TOKEN\"}"

curl -X PUT "$DT_URL/api/v2/extension-points/vuln-analyzer/extensions/trivy/config" \
  -H "X-Api-Key: $DT_API_KEY" -H "Content-Type: application/json" \
  -d "{\"config\":{\"enabled\":true,\"apiUrl\":\"$TRIVY_URL\",\"apiToken\":\"trivy-token\",\"scanOs\":true,\"scanLibrary\":true,\"ignoreUnfixed\":false}}"
```

!!! tip
    `scanOs` is off by default, which limits Dependency-Track to application dependencies. On a base image, most components are OS packages: leave it off and most findings are hidden.

## Step 2 — Upload the SBOM

```bash
trivy image my-app:v1.2.3 --format cyclonedx --output sbom.cdx.json

PROJECT=$(curl -s -X POST "$DT_URL/api/v1/bom" \
  -H "X-Api-Key: $DT_API_KEY" \
  -F "projectName=my-app" \
  -F "projectVersion=internet-facing" \
  -F "autoCreate=true" \
  -F "bom=@sbom.cdx.json" | jq -r .projectUuid)
```

The analysis is asynchronous. Wait until the findings show up:

```bash
curl -s "$DT_URL/api/v1/finding/project/$PROJECT" \
  -H "X-Api-Key: $DT_API_KEY" | jq length
```

!!! tip
    Create one project version per deployment context, such as `internal` and `internet-facing`, to compare the two scores side by side.

## Step 3 — Match the same SBOM against the same server

Reuse the SBOM from step 2, and point at the server Dependency-Track used, not your local database:

```bash
trivy sbom sbom.cdx.json \
  --server "$TRIVY_URL" --token "$TRIVY_TOKEN" \
  --format json --output report.json
```

This call only matches, against the database Dependency-Track used. With your own database, the two sides drift apart as soon as the runs differ in time or version, and part of the VEX annotates nothing.

## Step 4 — Generate the VEX

Use the `config.yaml` of *that* context ([Describe your context](configuration.md)):

```bash
vens generate \
  --config-file .vens/internet-facing.yaml \
  --sbom-serial-number "$(jq -r .serialNumber sbom.cdx.json)" \
  report.json \
  vex.cdx.json
```

vens requires `--sbom-serial-number` for its BOM-Links; Dependency-Track does not read it.

!!! warning "Keep the VEX at CycloneDX 1.6"
    That is the default. Every released Dependency-Track rejects a 1.7 document as an unrecognized spec version. See [`--cyclonedx-spec-version`](../reference/generate.md#-cyclonedx-spec-version-1617).

## Step 5 — Apply the VEX

In the UI, open the project, then **Apply VEX**. Over the API:

```bash
curl -X POST "$DT_URL/api/v1/vex" \
  -H "X-Api-Key: $DT_API_KEY" \
  -F "project=$PROJECT" \
  -F "vex=@vex.cdx.json"
```

Importing again overwrites the previous values, so a scheduled run keeps the scores current.

## Step 6 — Look at a finding

Open the project, then **Audit Vulnerabilities**, and select a finding. Its audit trail holds the change, commented `CycloneDX VEX`:

```
OWASP Vector: (None) → SL:5/M:5/O:5/S:5/ED:4/EE:4/A:4/ID:4/LC:5/LI:5/LAV:5/LAC:5/FD:5/RD:5/NC:5/PV:5
OWASP Score:  (None) → 22.5
```

This trail comes from a vens v0.6 run, whose vectors repeat four numbers over the 16 factors; since v0.7.0 each factor has its own level ([How vens rates a CVE](../concepts/cvss-vs-owasp.md#how-vens-rates-a-cve)).

Over the API, `GET /api/v1/finding/project/$PROJECT` lists every finding's vector and score. Dependency-Track keeps one OWASP score per analysis: its likelihood, technical impact and business impact fields all hold that score.

---

## Known limits

- **Ranking still follows CVSS.** Dependency-Track shows the OWASP score, but severity, the findings list and the dashboards follow CVSS: two projects with very different contextual scores show the same severity breakdown.
- **No `vens:*` properties, and no vens severity.** Dependency-Track 5.2.2 ignores `vens:rating-policy`, `vens:impact-basis` and `vens:impact-provenance`, and a finding keeps the severity it had. The VEX it exports carries only its own ratings, such as NVD's CVSS. Keep the vens VEX to reproduce a rating, and use **[Get your top 10](prioritize-cves.md#step-4-get-your-top-10)** to keep the fallback CVEs (`missing-cvss-v3-fallback`) in their own list.
- **The 16-factor panel is not on the finding.** Dependency-Track's OWASP Risk Rating panel is on the global vulnerability page and reads that vulnerability's own vector, which a VEX import does not touch.
- **The scores come from an LLM.** They are a ranking aid, not a verdict: see [Limitations](../concepts/limitations.md), and pass [`--attest`](../reference/generate.md#-attest) to keep the per-CVE reasoning as audit evidence.
