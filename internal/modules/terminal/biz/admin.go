package biz

import (
	"context"
	"errors"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
	"time"
)

var ErrVerification = errors.New("terminal verification failed")

type AdminAccess interface {
	VerifyTerminalPassword(context.Context, security.Principal, string, func() error) error
}
type AdminOTP interface {
	Consume(context.Context, security.Principal, string) error
}
type AdminTargets interface {
	AdminTarget(string, string) (Target, error)
}

func (u *UseCase) WithAdminAccess(access AdminAccess, targets AdminTargets, otp AdminOTP) *UseCase {
	u.adminOTP = otp
	u.adminAccess = access
	u.adminTargets = targets
	return u
}

func (u *UseCase) resolveShell(ctx context.Context, kind Kind, org, host string) (Target, error) {
	t, err := u.targets.ResolveHost(ctx, org, host)
	if err != nil {
		return Target{}, err
	}
	if t.OrganizationID != org || t.ManagedHostID != host || t.Kind != KindHost {
		return Target{}, ErrTargetNotFound
	}
	if kind == KindAdmin {
		if u.adminTargets == nil {
			return Target{}, ErrAccessDenied
		}
		return u.adminTargets.AdminTarget(org, host)
	}
	if t.SSHUser == "root" || t.SSHUser == "0" {
		return Target{}, ErrAccessDenied
	}
	return t, nil
}

func (u *UseCase) CreateAdminSession(ctx context.Context, p security.Principal, host, password, code, ip, ua, request string) (Credential, error) {
	result, err := u.adminSession(ctx, p, host, password, code, ip, ua, request)
	if err != nil && validIdentifier(host) {
		id, idErr := u.newID()
		if idErr != nil {
			return Credential{}, idErr
		}
		action := "terminal_admin.denied"
		if errors.Is(err, ErrVerification) {
			action = "terminal_admin.verification_failed"
		}
		if auditErr := u.audit.Record(ctx, sharedaudit.Event{ID: id, OrganizationID: p.OrganizationID, ActorID: p.UserID, Action: action, ResourceType: "managed_host", ResourceID: host, RequestID: request, CreatedAt: u.now().UTC()}); auditErr != nil {
			return Credential{}, auditErr
		}
	}
	return result, err
}

func (u *UseCase) adminSession(ctx context.Context, p security.Principal, host, password, code, ip, ua, request string) (Credential, error) {
	if !p.Valid() || p.Role != security.RoleOwner || p.Require(security.PermissionTerminalHostOpen) != nil || u.adminAccess == nil || u.adminOTP == nil {
		return Credential{}, ErrAccessDenied
	}
	policy, err := u.effectiveOrganizationPolicy(ctx, p.OrganizationID)
	if err != nil {
		return Credential{}, err
	}
	if !policy.AllowsHost(p.Role, host) {
		return Credential{}, ErrAccessDenied
	}
	target, err := u.resolveShell(ctx, KindAdmin, p.OrganizationID, host)
	if err != nil {
		return Credential{}, err
	}
	if u.adminAccess.VerifyTerminalPassword(ctx, p, password, func() error { return u.adminOTP.Consume(ctx, p, code) }) != nil {
		return Credential{}, ErrVerification
	}
	policy.MaximumDuration = min(policy.MaximumDuration, 15*time.Minute)
	policy.IdleTimeout = min(policy.IdleTimeout, 2*time.Minute, policy.MaximumDuration/2)
	return u.createSession(ctx, p, target, policy, ip, ua, request)
}

func terminalAction(kind Kind, action string) string {
	if kind == KindAdmin {
		return "terminal_admin." + action
	}
	return "terminal_session." + action
}
