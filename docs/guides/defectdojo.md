# Import the VEX into DefectDojo

This guide turns a vens VEX into [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) findings that carry the vens severity.

!!! warning "DefectDojo needs a fix first"
    A vens VEX points at the components of its SBOM through BOM-links, and DefectDojo does not resolve them yet: every finding comes out as `None:None`. The fix is [DefectDojo#17208](https://github.com/DefectDojo/django-DefectDojo/pull/17208). Until your DefectDojo has it, import [one merged file](#until-the-fix-ships-one-file) instead.

---

## What you get

One finding per CVE and package, with the vens severity: critical, high, medium or low. DefectDojo keeps the severity only: no OWASP vector or score, no CVSS, description or fix version.

DefectDojo does not scan anything itself. The CVEs come from the VEX, and an SBOM without vulnerabilities adds no finding.

---

## Import

```bash
export DD_URL=https://defectdojo.example.com
export DD_API_KEY=...   # a DefectDojo API v2 key

curl -X POST "$DD_URL/api/v2/import-scan/" \
  -H "Authorization: Token $DD_API_KEY" \
  -F "scan_type=CycloneDX Scan" \
  -F "product_type_name=my-team" \
  -F "product_name=my-app" \
  -F "engagement_name=vens" \
  -F "auto_create_context=true" \
  -F "file=@vex.cdx.json"
```

Each call creates a new test in the `vens` engagement.

## Until the fix ships: one file

Copy the SBOM components into the VEX and strip the BOM-link prefixes:

```bash
jq -s '.[1] + {components: .[0].components}
       | .vulnerabilities[].affects[].ref |= sub("^urn:cdx:[^#]*#"; "")' \
  sbom.cdx.json vex.cdx.json > vex-defectdojo.cdx.json
```

`sbom.cdx.json` is the Trivy CycloneDX SBOM whose serial you gave vens with `--sbom-serial-number`. Import `vex-defectdojo.cdx.json` as above. A package installed twice in the image still comes out as `None:None`: Trivy gives its copies random refs.

---

## Good to know

- **One test per vens run.** Reimporting a VEX into the same test does not change a severity already there. Delete the previous test, then import the new run.
- **Keep Trivy's own findings out of the product.** DefectDojo does not merge them with the VEX, so you get each CVE twice. When deduplication does match them (both imported as `CycloneDX Scan`), the finding imported first keeps its severity.

Trouble or feedback: [vens#466](https://github.com/venslabs/vens/issues/466).
