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

package reportformat

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetect(t *testing.T) {
	tests := []struct {
		name        string
		report      string
		want        Format
		wantUnknown bool
		wantErr     bool
	}{
		{name: "grype", report: `{"matches":[],"source":{"type":"image"},"descriptor":{"name":"grype"}}`, want: Grype},
		{name: "trivy with results", report: `{"SchemaVersion":2,"Results":[{"Target":"t"}]}`, want: Trivy},
		{name: "trivy scan that found nothing", report: `{"SchemaVersion":2,"ArtifactName":"alpine:3.21","ArtifactType":"container_image"}`, want: Trivy},
		{name: "results without schema version", report: `{"Results":[]}`, want: Trivy},
		{name: "schema version alone", report: `{"SchemaVersion":2,"Findings":[{}]}`, wantUnknown: true},
		{name: "unknown object", report: `{"foo":"bar"}`, wantUnknown: true},
		{name: "null", report: `null`, wantUnknown: true},
		{name: "not an object", report: `[]`, wantErr: true},
		{name: "not json", report: `{`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Detect([]byte(tt.report))
			switch {
			case tt.wantUnknown:
				require.ErrorIs(t, err, ErrUnknown)
			case tt.wantErr:
				require.Error(t, err)
				assert.False(t, errors.Is(err, ErrUnknown))
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}
