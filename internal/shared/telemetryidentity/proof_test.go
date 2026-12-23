package telemetryidentity

import (
	"strings"
	"testing"
)

func TestProofBindsEveryManagedDeploymentIdentityField(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	identity := Identity{
		OrganizationID: "org-1", ProjectID: "project-1", ApplicationID: "application-1",
		EnvironmentID: "environment-1", ReleaseID: "release-1", DeploymentID: "deployment-1",
		RuntimeTargetID: "target-1", ManagedHostID: "host-1",
	}
	proof, err := Sign(key, identity)
	if err != nil || !Verify(key, identity, proof) {
		t.Fatalf("proof=%q err=%v", proof, err)
	}
	identity.DeploymentID = "deployment-2"
	if Verify(key, identity, proof) {
		t.Fatal("proof accepted for another deployment")
	}
	if Verify([]byte(strings.Repeat("x", 32)), identity, proof) {
		t.Fatal("proof accepted with another installation key")
	}
}

func TestProofRejectsInvalidInputs(t *testing.T) {
	identity := Identity{OrganizationID: "org-1"}
	if _, err := Sign([]byte("short"), identity); err == nil {
		t.Fatal("short key and partial identity were accepted")
	}
	if Verify([]byte(strings.Repeat("k", 32)), identity, "not-a-proof") {
		t.Fatal("malformed proof was accepted")
	}
}
