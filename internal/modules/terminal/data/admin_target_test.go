package data

import "testing"

func TestOperatorPin(t *testing.T) {
	a := AdminTargets{}
	for k, v := range map[string]string{"ADDRESS": "localhost:22", "HOST_KEY_SHA256": "SHA256:fixture", "PRIVATE_KEY_PEM": "fixture"} {
		t.Setenv("OWNDOCK_ADMIN_SSH_org_host_"+k, v)
	}
	if !a.Configured("org", "host") || a.Configured("other", "host") {
		t.Fatal("scope")
	}
}
