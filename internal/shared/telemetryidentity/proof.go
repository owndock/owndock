package telemetryidentity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
)

const minimumKeyBytes = 32

// EnvironmentVariable reuses the existing v1 deployment environment channel
// so the proof does not change the strict Agent wire document. The Agent
// removes this dedicated entry and places its value only in the managed OTEL
// resource attribute list.
const EnvironmentVariable = "OWNDOCK_TELEMETRY_PROOF"

var ErrInvalidIdentity = errors.New("telemetry identity is invalid")

// Identity is the immutable control-plane identity assigned to one managed
// deployment. Proofs are transported only as an input to Agent trace ingest
// and are removed before a batch is forwarded to the trace provider.
type Identity struct {
	OrganizationID  string
	ProjectID       string
	ApplicationID   string
	EnvironmentID   string
	ReleaseID       string
	DeploymentID    string
	RuntimeTargetID string
	ManagedHostID   string
}

func Sign(key []byte, identity Identity) (string, error) {
	if len(key) < minimumKeyBytes || !identity.valid() {
		return "", ErrInvalidIdentity
	}
	mac := hmac.New(sha256.New, key)
	writeString(mac, "owndock-managed-trace-identity-v1")
	for _, value := range identity.values() {
		writeString(mac, value)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func Verify(key []byte, identity Identity, proof string) bool {
	if strings.TrimSpace(proof) != proof {
		return false
	}
	expected, err := Sign(key, identity)
	if err != nil {
		return false
	}
	actual, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil {
		return false
	}
	expectedBytes, _ := base64.RawURLEncoding.DecodeString(expected)
	return hmac.Equal(actual, expectedBytes)
}

func (identity Identity) valid() bool {
	for _, value := range identity.values() {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value || len(value) > 200 {
			return false
		}
	}
	return true
}

func (identity Identity) values() []string {
	return []string{
		identity.OrganizationID,
		identity.ProjectID,
		identity.ApplicationID,
		identity.EnvironmentID,
		identity.ReleaseID,
		identity.DeploymentID,
		identity.RuntimeTargetID,
		identity.ManagedHostID,
	}
}

func writeString(writer hash.Hash, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = writer.Write(size[:])
	_, _ = writer.Write([]byte(value))
}
