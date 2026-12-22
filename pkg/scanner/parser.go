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

package scanner

import (
	"fmt"

	"github.com/venslabs/vens/pkg/generator"
	"github.com/venslabs/vens/pkg/scanner/reportformat"
)

// ReportScanner interface for different vulnerability scanner formats.
// Implementations parse scanner-specific reports into a common Vulnerability format.
type ReportScanner interface {
	// Parse reads and converts a scanner report to common Vulnerability format
	Parse(data []byte) ([]generator.Vulnerability, error)

	// Name returns the scanner name (e.g., "trivy", "grype")
	Name() string
}

// ScannerType represents supported scanner types
type ScannerType string

const (
	ScannerTrivy ScannerType = "trivy"
	ScannerGrype ScannerType = "grype"
)

// DetectFormat automatically detects the scanner format by examining JSON structure.
// Returns the appropriate scanner or an error if format is unknown.
func DetectFormat(data []byte) (ReportScanner, error) {
	format, err := reportformat.Detect(data)
	if err != nil {
		return nil, err
	}
	return NewScanner(ScannerType(format))
}

// NewScanner creates a scanner for the specified scanner type.
func NewScanner(scannerType ScannerType) (ReportScanner, error) {
	switch scannerType {
	case ScannerTrivy:
		return &TrivyScanner{}, nil
	case ScannerGrype:
		return &GrypeScanner{}, nil
	default:
		return nil, fmt.Errorf("unsupported scanner type: %s", scannerType)
	}
}
