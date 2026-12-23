package agentprotocol

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/owndock/owndock/internal/shared/rollout"
	"slices"
)

// A legacy agent cannot validate a progressive command as an ordinary cutover.
func (c IngressCommand) DesiredDigest() (string, error) {
	if !c.Rollout.Valid(c.Strategy) {
		return "", ErrCommandInvalid
	}
	digest, err := IngressConfigDigest(c.HostRevision, c.Routes)
	if err != nil || c.Strategy == "" {
		return digest, err
	}
	if !rollout.Valid(c.Strategy) || len(c.ProbeRouteIDs) == 0 {
		return "", ErrCommandInvalid
	}
	h := sha256.New()
	writeFingerprintString(h, "owndock-rollout-v1")
	writeFingerprintString(h, digest)
	writeFingerprintString(h, c.Strategy)
	if p := c.Rollout; p != (rollout.Policy{}) {
		writeFingerprintString(h, "policy-v1")
		writeFingerprintString(h, p.Steps)
		if p.Watch {
			writeFingerprintString(h, "watch-v1")
		}
		for _, n := range []int{p.Seconds, p.ErrorBPS, p.P95MS, p.Minimum} {
			writeFingerprintInt64(h, int64(n))
		}
	}
	for _, id := range c.ProbeRouteIDs {
		writeFingerprintString(h, id)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Stage identifies a single prepare command. The durable digest covers
// the entire immutable plan and stays constant through commit and abort.
func (c IngressCommand) ValidStage() bool {
	return c.Stage == 0 || c.Rollout != (rollout.Policy{}) && slices.Contains(c.Rollout.Weights(c.Strategy), c.Stage)
}
func (c IngressCommand) RequiresStage() bool { return c.Rollout != (rollout.Policy{}) }
