package biz

import (
	"context"
	"github.com/owndock/owndock/internal/shared/security"
)

// VerifyTerminalPassword rechecks the current account without issuing another login session.
func (u *UseCase) VerifyTerminalPassword(ctx context.Context, p security.Principal, password string, verify func() error) error {
	if !p.Valid() || p.Role != security.RoleOwner || password == "" || len(password) > 1024 || u.loginGuard == nil || u.loginLimit < 1 || u.loginWindow <= 0 {
		return ErrInvalidCredentials
	}
	key := loginAttemptKey("terminal:" + p.OrganizationID + ":" + p.UserID)
	allowed, _, err := u.loginGuard.ReserveLoginAttempt(ctx, key, u.now().UTC(), u.loginLimit, u.loginWindow)
	if err != nil || !allowed {
		return ErrInvalidCredentials
	}
	user, err := u.repository.GetUserCredential(ctx, p.OrganizationID, p.UserID)
	if err != nil || user.Disabled || user.PasswordHash == "" || !u.passwords.Verify(password, user.PasswordHash) {
		return ErrInvalidCredentials
	}
	if verify == nil || verify() != nil {
		return ErrInvalidCredentials
	}
	return u.loginGuard.ResetLoginAttempts(ctx, key)
}
