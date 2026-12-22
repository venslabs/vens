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

// Package reportformat tells which scanner wrote a JSON report. It has no
// dependency on the scanner parsers, so enrich can use it too.
package reportformat

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Format is the scanner that wrote a report.
type Format string

const (
	Trivy Format = "trivy"
	Grype Format = "grype"
)

// ErrUnknown is returned for a JSON object that is neither a Trivy nor a
// Grype report.
var ErrUnknown = errors.New("unknown report format: unable to detect scanner type")

// Detect reads the report's top-level keys. Grype writes "matches". Trivy
// writes "Results" unless the scan found nothing to list; such a report still
// counts as Trivy when it has both "SchemaVersion" and "ArtifactName", so that
// another tool's JSON with a SchemaVersion of its own does not.
func Detect(data []byte) (Format, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return "", fmt.Errorf("failed to unmarshal JSON: %w", err)
	}
	if _, ok := top["matches"]; ok {
		return Grype, nil
	}
	if _, ok := top["Results"]; ok {
		return Trivy, nil
	}
	_, hasSchemaVersion := top["SchemaVersion"]
	_, hasArtifactName := top["ArtifactName"]
	if hasSchemaVersion && hasArtifactName {
		return Trivy, nil
	}
	return "", ErrUnknown
}
