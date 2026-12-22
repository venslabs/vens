// Copyright 2025 venslabs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command structure and workflow inspired by github.com/AkihiroSuda/vexllm

package generate

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/venslabs/vens/cmd/vens/version"
	"github.com/venslabs/vens/pkg/attestation"
	"github.com/venslabs/vens/pkg/generator"
	"github.com/venslabs/vens/pkg/llm"
	"github.com/venslabs/vens/pkg/llm/llmfactory"
	outputhandler "github.com/venslabs/vens/pkg/outputhandler"
	"github.com/venslabs/vens/pkg/riskconfig"
	"github.com/venslabs/vens/pkg/scanner"
	"github.com/venslabs/vens/pkg/trivypluginutil"
)

func New() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate INPUT OUTPUT",
		Short: "Score CVEs by real risk, output CycloneDX VEX",
		Long: `Generate Vulnerability-Exploitability eXchange (VEX) information that rates each CVE by its OWASP risk
in your deployment.

config.yaml describes the deployment: how it is exposed, the data it handles, how critical it is, how
many people's personal data it holds, and what logs and records an attack on it
(https://venslabs.github.io/vens/reference/config-schema/).

For each CVE, the LLM answers one question per OWASP factor it is asked, up to 7 of the 16, each from
a closed list of named answers. vens sets the others from the scan report, the config or a fixed
level, Loss of confidentiality, integrity and availability from the worst C, I and A of the CVE's
CVSS v3 vectors, Financial damage and Reputation damage from what business_criticality declares at
the CVE's worst technical loss, the highest of those three, then computes every level, the OWASP
vector and the rating:
  Likelihood = the average of the 8 threat agent and vulnerability factors
  Impact     = the business impact when data_subjects is declared, the technical impact otherwise,
               each the average of its 4 factors; each VEX vulnerability names it in vens:impact-basis
  Severity   = OWASP's matrix of the likelihood and impact levels
  Score      = Likelihood × Impact, a vens number, not OWASP's

A missing input takes a fallback, counted in the run summary, unless --strict fails the run: an
answer to a question read as cannot_tell, and Motive, Opportunity and Ease of exploit for a CVE
with no description, count as the worst answer; undeclared, detection makes Intrusion detection 9,
traceability makes Loss of accountability 7 or 9, and data_subjects leaves Privacy violation at the
model's band and every finding rated on its technical impact; a CVE with no usable CVSS v3 vector
has Loss of confidentiality, integrity and availability at 9, and so Financial damage and
Reputation damage at the worst case business_criticality declares. Unset, availability_requirement
reads Loss of availability in the primary services column, counted as
availability_requirement_missing, and --strict does not fail the run for it. A CVE whose usable
CVSS v3 vectors give C:N has Privacy violation at 3, not asked.

A CVE whose description says it is disputed or not a security issue, or that the report rates low
while NVD rates it high or critical, is flagged: one more call, the adjustment, when it has a field
left to ask, may lower the Opportunity of a CVE with a description and, through a confidentiality
question, Privacy violation, even below these fallbacks, and no other level. The adjustment's
cannot_tell keeps the baseline: it is not counted and does not fail a --strict run.`,
		Example:               Example(),
		Args:                  cobra.ExactArgs(2),
		RunE:                  action,
		DisableFlagsInUseLine: true,
	}

	flags := cmd.Flags()
	flags.String("llm", llm.Auto, fmt.Sprintf("LLM backend (%v)", llm.Names))
	flags.Float64("llm-temperature", 0.0, "Sampling temperature, sent only when passed; otherwise each provider uses its own default. Some models reject it.")
	flags.Int("llm-batch-size", generator.DefaultBatchSize, "LLM batch size")
	flags.Int("llm-seed", 0, "Seed (0 means no explicit seed)")
	flags.String("config-file", "", "Path to config.yaml file with OWASP factors")
	flags.String("input-format", "auto", "Input format ([auto trivy grype])")
	flags.String("output-format", "auto", "Output format ([auto cyclonedxvex])")
	flags.String("cyclonedx-spec-version", outputhandler.DefaultSpecVersion, fmt.Sprintf("CycloneDX spec version for VEX output (%s)", strings.Join(outputhandler.SupportedSpecVersions, " ")))
	flags.String("debug-dir", "", "Directory to save debug files (prompts, responses)")
	flags.String("sbom-serial-number", "", "SBOM serial number for BOM-Link (format: urn:uuid:...)")
	flags.Int("sbom-version", 1, "SBOM version for BOM-Link (default: 1)")
	flags.Bool("attest", false, "Emit a CycloneDX Attestations (CDXA) sibling file with prompt hash, input hash, model, seed, raw LLM response")
	flags.String("attest-signing-key", "", "Path to an unencrypted PKCS#8 PEM P-256 private key used to sign the --attest file (requires --attest)")
	flags.String("attest-signing-key-id", "", "Optional key id label recorded in the signature (requires --attest-signing-key; default: SHA-256 fingerprint of the public key)")
	flags.Bool("strict", false, "Fail a run that would use a worst-case fallback, and write no VEX or attestation: an undeclared data_subjects, detection or traceability; a CVE with no description, or with no usable CVSS v3 vector; or an answer to a question read as cannot_tell (the adjustment's cannot_tell keeps the baseline)")

	return cmd
}

func Example() string {
	exe := "vens"
	if trivypluginutil.IsTrivyPluginMode() {
		exe = "trivy " + exe
	}
	return fmt.Sprintf(`  # Basic usage
  export OPENAI_API_KEY=...
  export OPENAI_MODEL=gpt-5.4-mini

  # Scan an image and generate a vulnerability report
  trivy image nginx:1.25 --format=json > report.json

  # The serialNumber of the CycloneDX SBOM paired with this scan
  # (jq -r .serialNumber sbom.cdx.json), or an ad-hoc one:
  SBOM_UUID="urn:uuid:$(uuidgen | tr '[:upper:]' '[:lower:]')"

  # Rate each CVE's OWASP risk with the LLM
  %[1]s generate --config-file config.yaml --sbom-serial-number "$SBOM_UUID" report.json output.cdx.json

  # Example config.yaml:
  # schema_version: %[2]d
  # project:
  #   name: "nginx-production"
  #   description: "Production web server"
  # context:
  #   exposure: "internet"              # internal | private | internet
  #   data_sensitivity: "high"          # low | medium | high | critical
  #   business_criticality: "critical"  # low | medium | high | critical
  #   notes: "Handles customer PII"     # optional
`, exe, riskconfig.SchemaVersion)
}

func action(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	flags := cmd.Flags()

	configPath, _ := flags.GetString("config-file")
	if configPath == "" {
		return fmt.Errorf("--config-file is required")
	}

	// Load config.yaml with context hints (read once so --attest can hash these bytes)
	cfgBytes, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file %q: %w", configPath, err)
	}
	cfg, err := riskconfig.Parse(cfgBytes)
	if err != nil {
		return fmt.Errorf("failed to load config file %q: %w", configPath, err)
	}
	if cfg == nil {
		return fmt.Errorf("config file %q is empty or invalid", configPath)
	}
	// Before anything is spent: the run's counters come only once it ends.
	for _, w := range cfg.Warnings() {
		slog.WarnContext(ctx, w)
	}
	strict, err := flags.GetBool("strict")
	if err != nil {
		return err
	}
	// Refused at load, before any provider is set up: a missing API key must
	// not come first.
	if strict {
		if err := generator.CheckStrictConfig(cfg); err != nil {
			return err
		}
	}

	slog.InfoContext(ctx, "Config loaded",
		"schema_version", cfg.SchemaVersion,
		"project", cfg.Project.Name,
		"exposure", cfg.Context.Exposure,
		"data_sensitivity", cfg.Context.DataSensitivity,
		"business_criticality", cfg.Context.BusinessCriticality,
		"listener", cfg.Context.Listener,
		"undeclared", strings.Join(cfg.Undeclared(), ","),
	)

	var o generator.Opts
	o.Config = cfg
	o.Strict = strict

	llmName, err := flags.GetString("llm")
	if err != nil {
		return err
	}
	var provider, model string
	o.LLM, provider, model, err = llmfactory.New(ctx, llmName)
	if err != nil {
		return err
	}
	// Temperature is only forwarded when the user actually passed
	// --llm-temperature: the 0.0 default is our choice, not the user's, and
	// some models (Anthropic's current generation) reject an explicit
	// temperature outright.
	if flags.Changed("llm-temperature") {
		t, err := flags.GetFloat64("llm-temperature")
		if err != nil {
			return err
		}
		o.Temperature = &t
	}
	o.BatchSize, err = flags.GetInt("llm-batch-size")
	if err != nil {
		return err
	}
	o.Seed, err = flags.GetInt("llm-seed")
	if err != nil {
		return err
	}
	o.DebugDir, err = flags.GetString("debug-dir")
	if err != nil {
		return err
	}

	attestEnabled, err := flags.GetBool("attest")
	if err != nil {
		return err
	}
	attestSigningKeyPath, err := flags.GetString("attest-signing-key")
	if err != nil {
		return err
	}
	attestSigningKeyID, err := flags.GetString("attest-signing-key-id")
	if err != nil {
		return err
	}
	if flags.Changed("attest-signing-key") && attestSigningKeyPath == "" {
		return fmt.Errorf("--attest-signing-key is empty")
	}
	attestSigner, err := resolveAttestSigner(attestEnabled, attestSigningKeyPath, attestSigningKeyID)
	if err != nil {
		return err
	}

	g, err := generator.New(o)
	if err != nil {
		return err
	}

	inputPath, outputPath := args[0], args[1]

	// Read vulnerability report
	inputB, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("failed to read input file: %w", err)
	}

	// Detect scanner format
	inputFormat, err := flags.GetString("input-format")
	if err != nil {
		return err
	}

	var reportScanner scanner.ReportScanner
	if inputFormat == "" || inputFormat == "auto" {
		// Auto-detect format
		reportScanner, err = scanner.DetectFormat(inputB)
		if err != nil {
			return fmt.Errorf("failed to detect input format: %w", err)
		}
		slog.InfoContext(ctx, "Auto-detected input format", "format", reportScanner.Name())
	} else {
		// Use explicit format
		reportScanner, err = scanner.NewScanner(scanner.ScannerType(inputFormat))
		if err != nil {
			return fmt.Errorf("failed to create scanner: %w", err)
		}
		slog.DebugContext(ctx, "Using explicit input format", "format", inputFormat)
	}

	// Resolve and validate every output-related flag BEFORE creating the
	// output file: os.Create truncates an existing file, so it must run only
	// once every value that can fail validation has been checked.
	outputFormat, err := flags.GetString("output-format")
	if err != nil {
		return err
	}

	if outputFormat == "" || outputFormat == "auto" {
		outputFormat = "cyclonedxvex"
		slog.DebugContext(ctx, "Automatically choosing output format", "format", outputFormat)
	}

	sbomUUID, sbomVersion, err := extractSBOMMetadata(flags)
	if err != nil {
		return fmt.Errorf("failed to extract SBOM metadata: %w", err)
	}

	specVersionStr, err := flags.GetString("cyclonedx-spec-version")
	if err != nil {
		return err
	}
	specVersion, err := outputhandler.ParseSpecVersion(specVersionStr)
	if err != nil {
		return err
	}

	// The VEX gets its own serialNumber; the attestation links back to it.
	vexUUID := uuid.NewString()

	var newHandler func(w io.Writer) outputhandler.OutputHandler
	switch outputFormat {
	case "cyclonedxvex":
		newHandler = func(w io.Writer) outputhandler.OutputHandler {
			return outputhandler.NewCycloneDxVexOutputHandler(w, sbomUUID, sbomVersion, vexUUID, specVersion)
		}
	case "sarif":
		return fmt.Errorf("generate writes the VEX only: render it as SARIF with vens enrich --output-format sarif")
	default:
		return fmt.Errorf("unknown output format %q", outputFormat)
	}

	// Parse vulnerabilities
	vulns, err := reportScanner.Parse(inputB)
	if err != nil {
		return fmt.Errorf("failed to parse vulnerabilities: %w", err)
	}

	if err := checkBOMRefs(vulns); err != nil {
		return err
	}

	// Flags are validated and the report has parsed; only now is it safe to
	// prepare the output. Write to a temp file in the destination directory
	// and rename it into place only on success, so a failure during
	// generation never truncates an existing output file.
	outputW, err := tempOutputFile(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	tmpPath := outputW.Name()
	committed := false
	defer func() {
		outputW.Close() //nolint:errcheck
		if !committed {
			os.Remove(tmpPath) //nolint:errcheck
		}
	}()

	h := newHandler(outputW)

	// commit flushes the handler, then atomically moves the temp file into
	// place. From here on the deferred cleanup must not remove it.
	commit := func() error {
		if err := h.Close(); err != nil {
			return fmt.Errorf("failed to close output: %w", err)
		}
		if err := outputW.Close(); err != nil {
			return fmt.Errorf("failed to close output file: %w", err)
		}
		if err := os.Rename(tmpPath, outputPath); err != nil {
			return fmt.Errorf("failed to move output file into place: %w", err)
		}
		committed = true
		return nil
	}

	if len(vulns) == 0 {
		slog.WarnContext(ctx, "No vulnerabilities found in the report")
		return commit()
	}

	slog.InfoContext(ctx, "Processing vulnerabilities", "count", len(vulns))

	var attestor *attestation.Builder
	if attestEnabled {
		attestor = attestation.NewBuilder(attestation.Opts{
			VensVersion: version.GetVersion(),
			Provider:    provider,
			Model:       model,
			Seed:        o.Seed,
			Temperature: o.Temperature,
			InputHash:   attestation.HashInput(inputB),
			ConfigHash:  attestation.HashInput(cfgBytes),
			VEXUUID:     vexUUID,
			VEXVersion:  sbomVersion,
			SpecVersion: specVersion,
			Signer:      attestSigner,
		})
		g.SetAttestor(attestor)
	}

	// Generate risk scores using LLM
	if err = g.GenerateRiskScore(ctx, vulns, h.HandleVulnRatings); err != nil {
		return fmt.Errorf("failed to generate risk scores: %w", err)
	}

	if err := commit(); err != nil {
		return err
	}

	if attestor != nil && attestor.BatchCount() > 0 {
		atPath := attestation.SiblingPath(outputPath)
		atW, err := tempOutputFile(atPath)
		if err != nil {
			return fmt.Errorf("failed to create attestation file %q: %w", atPath, err)
		}
		atTmpPath := atW.Name()
		atCommitted := false
		defer func() {
			if !atCommitted {
				atW.Close()          //nolint:errcheck
				os.Remove(atTmpPath) //nolint:errcheck
			}
		}()
		if err := attestor.Write(atW); err != nil {
			return fmt.Errorf("failed to write attestation: %w", err)
		}
		if err := atW.Close(); err != nil {
			return fmt.Errorf("failed to close attestation file %q: %w", atPath, err)
		}
		if err := os.Rename(atTmpPath, atPath); err != nil {
			return fmt.Errorf("failed to move attestation file into place: %w", err)
		}
		atCommitted = true
		slog.InfoContext(ctx, "Attestation written", "path", atPath, "batches", attestor.BatchCount())
	}

	return nil
}

// checkBOMRefs fails the run when a parsed vulnerability has no component
// to point at (empty BOMRef). It runs before GenerateRiskScore so the run
// never pays for LLM calls on a report that cannot produce a VEX; Close
// keeps the same check as a backstop for ratings arriving by other paths.
// A row with no VulnID is never scored, so it is left out here too.
func checkBOMRefs(vulns []generator.Vulnerability) error {
	var ids []string
	for _, v := range vulns {
		if v.VulnID != "" && v.BOMRef == "" {
			ids = append(ids, v.VulnID)
		}
	}
	return outputhandler.UnreferencedError("cannot generate VEX", ids)
}

// resolveAttestSigner validates --attest-signing-key / --attest-signing-key-id
// fail-closed: a key without --attest, a key-id without a key, or an unreadable
// / unsupported key is an error before any output is written.
func resolveAttestSigner(attestEnabled bool, keyPath, keyID string) (*attestation.Signer, error) {
	if keyID != "" && keyPath == "" {
		return nil, fmt.Errorf("--attest-signing-key-id requires --attest-signing-key")
	}
	if keyPath == "" {
		return nil, nil
	}
	if !attestEnabled {
		return nil, fmt.Errorf("--attest-signing-key requires --attest")
	}
	key, err := attestation.LoadSigningKey(keyPath)
	if err != nil {
		return nil, err
	}
	if keyID == "" {
		keyID = attestation.DefaultKeyID(&key.PublicKey)
	}
	return &attestation.Signer{Key: key, KeyID: keyID}, nil
}

// TempPattern is the os.CreateTemp pattern of the temp file each output is
// written to before it is renamed into place.
const TempPattern = ".vens-*.tmp"

// tempOutputFile creates a temp file next to outputPath (same directory, so
// the later os.Rename stays on one filesystem and is atomic). The caller is
// responsible for closing, renaming, or removing it.
func tempOutputFile(outputPath string) (*os.File, error) {
	tmp, err := os.CreateTemp(filepath.Dir(outputPath), TempPattern)
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(outputFileMode(outputPath)); err != nil {
		tmp.Close()           //nolint:errcheck
		os.Remove(tmp.Name()) //nolint:errcheck
		return nil, err
	}
	return tmp, nil
}

// extractSBOMMetadata extracts UUID and version from flags.
// Returns the raw UUID string without urn:uuid: prefix.
func extractSBOMMetadata(flags *pflag.FlagSet) (sbomUUID string, version int, err error) {
	sbomSerialNumber, _ := flags.GetString("sbom-serial-number")
	sbomVersion, _ := flags.GetInt("sbom-version")

	if sbomSerialNumber == "" {
		return "", 0, fmt.Errorf("sbom-serial-number is required")
	}

	// Validate format: must start with urn:uuid:
	if !strings.HasPrefix(sbomSerialNumber, "urn:uuid:") {
		return "", 0, fmt.Errorf("sbom-serial-number must start with 'urn:uuid:' (got: %s)", sbomSerialNumber)
	}

	// Extract and validate UUID part
	uuidStr := strings.TrimPrefix(sbomSerialNumber, "urn:uuid:")
	if _, err := uuid.Parse(uuidStr); err != nil {
		return "", 0, fmt.Errorf("invalid UUID in sbom-serial-number: %w", err)
	}

	if sbomVersion == 0 {
		sbomVersion = 1
	}

	return uuidStr, sbomVersion, nil
}
