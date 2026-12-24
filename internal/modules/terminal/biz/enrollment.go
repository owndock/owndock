package biz

import (
	"context"
	"errors"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type Enrollment struct {
	Action   string
	Password string
	Code     string
}
type EnrollmentResult struct {
	Bound bool
	URI   string
}
type EnrollmentStore interface {
	Manage(context.Context, security.Principal, Enrollment) (EnrollmentResult, error)
}

func (u *UseCase) Enrollment(ctx context.Context, p security.Principal, r Enrollment, requestID string) (EnrollmentResult, error) {
	var out EnrollmentResult
	store, ok := u.adminOTP.(EnrollmentStore)
	if !ok || !p.Valid() || p.Role != security.RoleOwner || u.adminAccess == nil {
		return out, ErrAccessDenied
	}
	switch r.Action {
	case "status":
		return store.Manage(ctx, p, r)
	case "bind", "reset", "confirm", "unbind":
	default:
		return out, ErrInvalidSession
	}
	id, err := u.newID()
	if err != nil {
		return out, err
	}
	event := sharedaudit.Event{ID: id, OrganizationID: p.OrganizationID, ActorID: p.UserID, Action: "terminal_totp." + r.Action, ResourceType: "user", ResourceID: p.UserID, RequestID: requestID, CreatedAt: u.now().UTC()}
	err = u.adminAccess.VerifyTerminalPassword(ctx, p, r.Password, func() error {
		return u.transaction.WithinTransaction(ctx, func(tx context.Context) error {
			result, e := store.Manage(tx, p, r)
			if e != nil {
				return e
			}
			out = result
			return u.audit.Record(tx, event)
		})
	})
	if err != nil {
		event.Action = "terminal_totp.verification_failed"
		if e := u.audit.Record(ctx, event); e != nil {
			return EnrollmentResult{}, errors.Join(e, ErrVerification)
		}
		return EnrollmentResult{}, ErrVerification
	}
	return out, nil
}
