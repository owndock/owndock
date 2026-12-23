package biz

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/shared/security"
)

func SameWave(a, b Deployment) bool {
	return a.TriggerSource == TriggerSourceAutomatic && b.TriggerSource == TriggerSourceAutomatic && a.SourceBuildID != "" && a.SourceBuildID == b.SourceBuildID && a.OrganizationID == b.OrganizationID && a.ProjectID == b.ProjectID && a.ApplicationID == b.ApplicationID && a.EnvironmentID == b.EnvironmentID && a.ReleaseID == b.ReleaseID && a.RuntimeTargetID != b.RuntimeTargetID
}

// Recover only slots that still run this build. Creation also checks the
// sequence atomically, so a new deployment always wins over stale recovery.
func (u *UseCase) RecoverGroup(ctx context.Context, failed Deployment) error {
	watched := failed.Status == StatusSucceeded && failed.Report != nil && failed.Report.State == "requested" && failed.Report.RollbackID != ""
	if failed.TriggerSource != TriggerSourceAutomatic || failed.SourceBuildID == "" || (!watched && failed.Status != StatusFailed && failed.Status != StatusCanceled) {
		return nil
	}
	entries, err := u.repo.List(ctx, failed.ProjectID, failed.ApplicationID, failed.EnvironmentID)
	if err != nil {
		return err
	}
	p := security.Principal{OrganizationID: failed.OrganizationID, UserID: "system:group-recovery", SessionID: "system:group-recovery", Role: security.RoleMaintainer}
	var result error
	for _, d := range entries {
		if !SameWave(failed, d) {
			continue
		}
		if !d.Terminal() {
			result = errors.Join(result, ErrConflict)
			continue
		}
		if d.Status != StatusSucceeded {
			continue
		}
		var old Deployment
		current := true
		for _, v := range entries {
			if v.RuntimeTargetID != d.RuntimeTargetID || v.OrganizationID != d.OrganizationID {
				continue
			}
			if v.CutoverSequence > d.CutoverSequence {
				current = false
			}
			if v.Status == StatusSucceeded && v.CutoverSequence < d.CutoverSequence && v.CutoverSequence > old.CutoverSequence {
				old = v
			}
		}
		if !current || old.ReleaseID == "" || old.ReleaseID == d.ReleaseID {
			continue
		}
		key := "group:" + d.ID
		_, e := u.createDerivedFormal(ctx, p, d.ProjectID, d.ID, old.ReleaseID, key, key, AuditActionRollback, true)
		if !errors.Is(e, ErrStaleExecution) {
			result = errors.Join(result, e)
		}
	}
	return result
}
