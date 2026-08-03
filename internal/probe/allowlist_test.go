package probe

import "testing"

func TestValidateDefinition(t *testing.T) {
	cases := []struct {
		name    string
		def     ProbeDefinition
		wantErr bool
	}{
		{
			name: "allowed binary, no args",
			def:  ProbeDefinition{ID: "p1", Binary: "docker", Args: []string{"version"}},
		},
		{
			name: "allowed binary kubectl",
			def:  ProbeDefinition{ID: "p2", Binary: "kubectl", Args: []string{"get", "pods"}},
		},
		{
			name: "cat with allowed path",
			def:  ProbeDefinition{ID: "p3", Binary: "cat", Args: []string{"/etc/os-release"}},
		},
		{
			name:    "cat with disallowed path",
			def:     ProbeDefinition{ID: "p4", Binary: "cat", Args: []string{"/etc/shadow"}},
			wantErr: true,
		},
		{
			name:    "cat with no args is allowed (no path to check)",
			def:     ProbeDefinition{ID: "p5", Binary: "cat", Args: nil},
			wantErr: false,
		},
		{
			name:    "binary not in allowlist",
			def:     ProbeDefinition{ID: "p6", Binary: "bash", Args: []string{"-c", "id"}},
			wantErr: true,
		},
		{
			name:    "empty binary",
			def:     ProbeDefinition{ID: "p7", Binary: ""},
			wantErr: true,
		},
		{
			name:    "exec is not a valid probe binary despite being an agent capability elsewhere",
			def:     ProbeDefinition{ID: "p8", Binary: "exec"},
			wantErr: true,
		},
		{
			name:    "arbitrary shell metacharacters in binary field are just an unknown binary, never interpreted",
			def:     ProbeDefinition{ID: "p9", Binary: "docker; rm -rf /"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDefinition(tc.def)
			if tc.wantErr && err == nil {
				t.Errorf("ValidateDefinition(%+v) = nil, want error", tc.def)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("ValidateDefinition(%+v) = %v, want nil", tc.def, err)
			}
		})
	}
}
