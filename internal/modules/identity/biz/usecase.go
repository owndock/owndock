package biz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type IDGenerator func() (string, error)
type Clock func() time.Time

type Credentials struct {
	AccessToken  string
	ExpiresAt    time.Time
	User         User
	Organization Organization
}

type UseCase struct {
	repository       Repository
	transaction      transaction.Manager
	audit            sharedaudit.Recorder
	passwords        PasswordHasher
	tokens           SessionTokens
	newID            IDGenerator
	now              Clock
	sessionTTL       time.Duration
	loginGuard       LoginGuard
	loginLimit       int
	loginWindow      time.Duration
	maxSessions      int
	invitationTTL    time.Duration
	invitations      UserInvitationRepository
	adminSessions    AdministrativeSessionRepository
	passwordResets   PasswordResetRepository
	passwordResetTTL time.Duration
	oidc             OIDCRepository
	oidcExchangeTTL  time.Duration
}

func (u *UseCase) WithOIDC(repository OIDCRepository, exchangeTTL time.Duration) *UseCase {
	u.oidc, u.oidcExchangeTTL = repository, exchangeTTL
	return u
}

func (u *UseCase) WithPasswordResetPolicy(repository PasswordResetRepository, ttl time.Duration) *UseCase {
	u.passwordResets, u.passwordResetTTL = repository, ttl
	return u
}

func (u *UseCase) WithAdministrativeSessions(repository AdministrativeSessionRepository) *UseCase {
	u.adminSessions = repository
	return u
}

func NewUseCase(
	repository Repository,
	transaction transaction.Manager,
	auditRecorder sharedaudit.Recorder,
	passwords PasswordHasher,
	tokens SessionTokens,
	newID IDGenerator,
	now Clock,
	sessionTTL time.Duration,
) *UseCase {
	return &UseCase{
		repository: repository, transaction: transaction, audit: auditRecorder,
		passwords: passwords, tokens: tokens, newID: newID, now: now, sessionTTL: sessionTTL,
	}
}

func (u *UseCase) WithLoginProtection(
	guard LoginGuard,
	limit int,
	window time.Duration,
) *UseCase {
	u.loginGuard = guard
	u.loginLimit = limit
	u.loginWindow = window
	return u
}

func (u *UseCase) WithSessionPolicy(maximumActive int) *UseCase {
	u.maxSessions = maximumActive
	return u
}

func (u *UseCase) WithInvitationPolicy(repository UserInvitationRepository, ttl time.Duration) *UseCase {
	u.invitations, u.invitationTTL = repository, ttl
	return u
}

func (u *UseCase) CreatePasswordReset(ctx context.Context, principal security.Principal,
	userID, requestID string) (PasswordResetCredential, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return PasswordResetCredential{}, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" || len(userID) > 128 || u.passwordResets == nil ||
		u.adminSessions == nil || u.passwordResetTTL < 15*time.Minute ||
		u.passwordResetTTL > 24*time.Hour {
		return PasswordResetCredential{}, ErrNotFound
	}
	target, err := u.adminSessions.GetOrganizationUser(ctx, principal.OrganizationID, userID)
	if err != nil {
		return PasswordResetCredential{}, err
	}
	if target.Disabled {
		return PasswordResetCredential{}, ErrUserStatusConflict
	}
	return u.createPasswordReset(ctx, principal.OrganizationID, userID, principal.UserID,
		"identity.password_reset_create", requestID)
}

// CreateOperatorPasswordReset gives an installation operator a recovery path
// when the only Organization Owner cannot authenticate. It is deliberately not
// exposed through HTTP: callers must already have access to the Server process
// configuration and its restricted MongoDB credentials.
func (u *UseCase) CreateOperatorPasswordReset(ctx context.Context, email,
	requestID string) (PasswordResetCredential, error) {
	if u.passwordResets == nil || u.passwordResetTTL < 15*time.Minute ||
		u.passwordResetTTL > 24*time.Hour {
		return PasswordResetCredential{}, ErrInvalidPasswordReset
	}
	normalized, err := normalizeEmail(email)
	if err != nil {
		return PasswordResetCredential{}, err
	}
	user, err := u.repository.FindUserByEmail(ctx, normalized)
	if err != nil {
		return PasswordResetCredential{}, err
	}
	if user.Role != security.RoleOwner {
		return PasswordResetCredential{}, ErrNotFound
	}
	return u.createPasswordReset(ctx, user.OrganizationID, user.ID,
		"system:operator-recovery", "identity.password_reset_operator_create", requestID)
}

func (u *UseCase) createPasswordReset(ctx context.Context, organizationID, userID,
	actorID, action, requestID string) (PasswordResetCredential, error) {
	raw, tokenHash, err := u.tokens.New()
	if err != nil {
		return PasswordResetCredential{}, err
	}
	id, err := u.newID()
	if err != nil {
		return PasswordResetCredential{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return PasswordResetCredential{}, err
	}
	now := u.now().UTC()
	item, err := NewPasswordReset(id, organizationID, userID, tokenHash,
		actorID, now, u.passwordResetTTL)
	if err != nil {
		return PasswordResetCredential{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, createErr := u.passwordResets.CreatePasswordReset(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: organizationID, ActorID: actorID,
			Action: action, ResourceType: "user", ResourceID: userID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	if err != nil {
		return PasswordResetCredential{}, err
	}
	return PasswordResetCredential{Reset: item.Safe(), Token: raw}, nil
}

func (u *UseCase) CompletePasswordReset(ctx context.Context, rawToken, newPassword,
	requestID string) (int64, error) {
	rawToken = strings.TrimSpace(rawToken)
	if len(rawToken) < 32 || len(rawToken) > 256 || u.passwordResets == nil {
		return 0, ErrInvalidPasswordReset
	}
	if err := ValidatePassword(newPassword); err != nil {
		return 0, err
	}
	now := u.now().UTC()
	item, err := u.passwordResets.FindPasswordResetByTokenHash(ctx, u.tokens.Hash(rawToken), now)
	if err != nil {
		if errors.Is(err, ErrInvalidPasswordReset) || errors.Is(err, ErrNotFound) {
			return 0, ErrInvalidPasswordReset
		}
		return 0, err
	}
	user, err := u.repository.GetUserCredential(ctx, item.OrganizationID, item.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, ErrInvalidPasswordReset
		}
		return 0, err
	}
	if user.Disabled {
		return 0, ErrInvalidPasswordReset
	}
	if u.passwords.Verify(newPassword, user.PasswordHash) {
		return 0, ErrPasswordUnchanged
	}
	passwordHash, err := u.passwords.Hash(newPassword)
	if err != nil {
		return 0, err
	}
	consumed, err := item.Consume(now)
	if err != nil {
		return 0, ErrInvalidPasswordReset
	}
	auditID, err := u.newID()
	if err != nil {
		return 0, err
	}
	var revoked int64
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var consumeErr error
		revoked, consumeErr = u.passwordResets.ConsumePasswordReset(transactionContext,
			consumed, item.Version, user.PasswordHash, passwordHash)
		if consumeErr != nil {
			return consumeErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: item.OrganizationID, ActorID: item.UserID,
			Action: "identity.password_reset_complete", ResourceType: "user", ResourceID: item.UserID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	if errors.Is(err, ErrInvalidPasswordReset) || errors.Is(err, ErrPasswordConflict) {
		return 0, ErrInvalidPasswordReset
	}
	return revoked, err
}

func (u *UseCase) ListUsers(ctx context.Context, principal security.Principal) ([]User, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return nil, err
	}
	if u.invitations == nil {
		return nil, ErrInvalidInvitation
	}
	items, err := u.invitations.ListUsers(ctx, principal.OrganizationID)
	for index := range items {
		items[index].PasswordHash = ""
	}
	return items, err
}

func (u *UseCase) DisableUser(ctx context.Context, principal security.Principal,
	userID, requestID string) (User, int64, error) {
	return u.setUserDisabled(ctx, principal, userID, requestID, true)
}

func (u *UseCase) EnableUser(ctx context.Context, principal security.Principal,
	userID, requestID string) (User, error) {
	user, _, err := u.setUserDisabled(ctx, principal, userID, requestID, false)
	return user, err
}

func (u *UseCase) setUserDisabled(ctx context.Context, principal security.Principal,
	userID, requestID string, disabled bool) (User, int64, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return User{}, 0, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" || len(userID) > 128 || u.adminSessions == nil {
		return User{}, 0, ErrNotFound
	}
	current, err := u.adminSessions.GetOrganizationUser(ctx, principal.OrganizationID, userID)
	if err != nil {
		return User{}, 0, err
	}
	if current.Role == security.RoleOwner || current.ID == principal.UserID {
		return User{}, 0, ErrCannotDisableOwner
	}
	if current.Disabled == disabled {
		return current, 0, nil
	}
	auditID, err := u.newID()
	if err != nil {
		return User{}, 0, err
	}
	now := u.now().UTC()
	var updated User
	var revoked int64
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var updateErr error
		updated, revoked, updateErr = u.adminSessions.SetUserDisabled(
			transactionContext, principal.OrganizationID, userID, principal.UserID, now, disabled,
		)
		if updateErr != nil {
			return updateErr
		}
		action := "identity.user_enable"
		if disabled {
			action = "identity.user_disable"
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: action, ResourceType: "user", ResourceID: userID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	updated.PasswordHash = ""
	return updated, revoked, err
}

func (u *UseCase) GetOrganization(ctx context.Context, principal security.Principal) (Organization, error) {
	if err := principal.Require(security.PermissionProjectRead); err != nil {
		return Organization{}, err
	}
	return u.repository.GetOrganization(ctx, principal.OrganizationID)
}

func (u *UseCase) UpdateOrganization(
	ctx context.Context,
	principal security.Principal,
	name string,
	expectedVersion uint64,
	requestID string,
) (Organization, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return Organization{}, err
	}
	current, err := u.repository.GetOrganization(ctx, principal.OrganizationID)
	if err != nil {
		return Organization{}, err
	}
	if expectedVersion == 0 || current.Version != expectedVersion {
		return Organization{}, ErrOrganizationConflict
	}
	updated, err := current.Rename(name, principal.UserID, u.now().UTC())
	if err != nil {
		return Organization{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Organization{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		stored, updateErr := u.repository.UpdateOrganization(transactionContext, updated, expectedVersion)
		if updateErr != nil {
			return updateErr
		}
		updated = stored
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "organization.update", ResourceType: "organization", ResourceID: principal.OrganizationID,
			RequestID: requestID, CreatedAt: updated.UpdatedAt,
		})
	})
	return updated, err
}

func (u *UseCase) CreateInvitation(ctx context.Context, principal security.Principal,
	email, requestID string) (InvitationCredential, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return InvitationCredential{}, err
	}
	if u.invitationTTL < time.Minute || u.invitationTTL > 7*24*time.Hour {
		return InvitationCredential{}, ErrInvalidInvitation
	}
	if u.invitations == nil {
		return InvitationCredential{}, ErrInvalidInvitation
	}
	normalized, err := normalizeEmail(email)
	if err != nil {
		return InvitationCredential{}, err
	}
	if _, err := u.repository.FindUserByEmail(ctx, normalized); err == nil {
		return InvitationCredential{}, ErrUserAlreadyExists
	} else if !errors.Is(err, ErrNotFound) {
		return InvitationCredential{}, err
	}
	raw, tokenHash, err := u.tokens.New()
	if err != nil {
		return InvitationCredential{}, err
	}
	id, err := u.newID()
	if err != nil {
		return InvitationCredential{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return InvitationCredential{}, err
	}
	now := u.now().UTC()
	item, err := NewInvitation(id, principal.OrganizationID, normalized, tokenHash,
		principal.UserID, now, u.invitationTTL)
	if err != nil {
		return InvitationCredential{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, createErr := u.invitations.CreateInvitation(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.invitation_create", ResourceType: "user_invitation", ResourceID: item.ID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	if err != nil {
		return InvitationCredential{}, err
	}
	return InvitationCredential{Invitation: item.Safe(), Token: raw}, nil
}

func (u *UseCase) ListInvitations(ctx context.Context, principal security.Principal) ([]Invitation, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return nil, err
	}
	if u.invitations == nil {
		return nil, ErrInvalidInvitation
	}
	items, err := u.invitations.ListInvitations(ctx, principal.OrganizationID)
	for index := range items {
		items[index] = items[index].Safe()
	}
	return items, err
}

func (u *UseCase) RevokeInvitation(ctx context.Context, principal security.Principal,
	invitationID, requestID string) (Invitation, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return Invitation{}, err
	}
	if u.invitations == nil {
		return Invitation{}, ErrInvalidInvitation
	}
	item, err := u.invitations.GetInvitation(ctx, principal.OrganizationID, strings.TrimSpace(invitationID))
	if err != nil {
		return Invitation{}, err
	}
	if item.Status == InvitationStatusRevoked {
		return item.Safe(), nil
	}
	now := u.now().UTC()
	updated, err := item.Revoke(principal.UserID, now)
	if err != nil {
		return Invitation{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Invitation{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var updateErr error
		updated, updateErr = u.invitations.RevokeInvitation(transactionContext, updated, item.Version)
		if updateErr != nil {
			return updateErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.invitation_revoke", ResourceType: "user_invitation", ResourceID: item.ID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	return updated.Safe(), err
}

func (u *UseCase) AcceptInvitation(ctx context.Context, rawToken, password,
	requestID string) (Credentials, error) {
	return u.acceptInvitation(ctx, rawToken, "", password, requestID)
}

func (u *UseCase) AcceptInvitationNamed(ctx context.Context, rawToken, displayName, password,
	requestID string) (Credentials, error) {
	return u.acceptInvitation(ctx, rawToken, displayName, password, requestID)
}

func (u *UseCase) acceptInvitation(ctx context.Context, rawToken, displayName, password,
	requestID string) (Credentials, error) {
	rawToken = strings.TrimSpace(rawToken)
	if len(rawToken) < 32 || len(rawToken) > 256 || u.maxSessions < 1 || u.invitations == nil {
		return Credentials{}, ErrInvalidInvitation
	}
	if err := ValidatePassword(password); err != nil {
		return Credentials{}, err
	}
	now := u.now().UTC()
	invitation, err := u.invitations.FindInvitationByTokenHash(ctx, u.tokens.Hash(rawToken), now)
	if err != nil {
		if errors.Is(err, ErrInvalidInvitation) || errors.Is(err, ErrNotFound) {
			return Credentials{}, ErrInvalidInvitation
		}
		return Credentials{}, err
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = invitation.Email
	}
	passwordHash, err := u.passwords.Hash(password)
	if err != nil {
		return Credentials{}, err
	}
	userID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	sessionID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	user, err := NewInvitedUserWithDisplayName(userID, invitation.OrganizationID, displayName, invitation.Email,
		passwordHash, now)
	if err != nil {
		return Credentials{}, ErrInvalidInvitation
	}
	rawSession, sessionHash, err := u.tokens.New()
	if err != nil {
		return Credentials{}, err
	}
	session := Session{ID: sessionID, UserID: user.ID, TokenHash: sessionHash,
		CreatedAt: now, ExpiresAt: now.Add(u.sessionTTL)}
	accepted, err := invitation.Accept(user.ID, now)
	if err != nil {
		return Credentials{}, ErrInvalidInvitation
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if acceptErr := u.invitations.AcceptInvitation(transactionContext, accepted,
			invitation.Version, user, session); acceptErr != nil {
			return acceptErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: invitation.OrganizationID, ActorID: user.ID,
			Action: "identity.invitation_accept", ResourceType: "user", ResourceID: user.ID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	if err != nil {
		if errors.Is(err, ErrInvalidInvitation) || errors.Is(err, ErrUserAlreadyExists) {
			return Credentials{}, ErrInvalidInvitation
		}
		return Credentials{}, err
	}
	user.PasswordHash = ""
	return Credentials{AccessToken: rawSession, ExpiresAt: session.ExpiresAt, User: user}, nil
}

func (u *UseCase) Bootstrap(ctx context.Context, organizationName, email, password, requestID string) (Credentials, error) {
	return u.bootstrap(ctx, organizationName, email, email, password, requestID)
}

func (u *UseCase) BootstrapNamed(ctx context.Context, organizationName, displayName, email, password, requestID string) (Credentials, error) {
	return u.bootstrap(ctx, organizationName, displayName, email, password, requestID)
}

func (u *UseCase) bootstrap(ctx context.Context, organizationName, displayName, email, password, requestID string) (Credentials, error) {
	if strings.TrimSpace(displayName) == "" {
		displayName = email
	}
	if err := ValidatePassword(password); err != nil {
		return Credentials{}, err
	}
	passwordHash, err := u.passwords.Hash(password)
	if err != nil {
		return Credentials{}, err
	}
	now := u.now().UTC()
	organizationID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	userID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	sessionID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	organization, err := NewOrganization(organizationID, organizationName, now)
	if err != nil {
		return Credentials{}, err
	}
	user, err := NewOwnerWithDisplayName(userID, organization.ID, displayName, email, passwordHash, now)
	if err != nil {
		return Credentials{}, err
	}
	organization.CreatedBy = user.ID
	organization.UpdatedBy = user.ID
	rawToken, tokenHash, err := u.tokens.New()
	if err != nil {
		return Credentials{}, err
	}
	session := Session{
		ID: sessionID, UserID: user.ID, TokenHash: tokenHash,
		CreatedAt: now, ExpiresAt: now.Add(u.sessionTTL),
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		hasUsers, err := u.repository.HasUsers(transactionContext)
		if err != nil {
			return err
		}
		if hasUsers {
			return ErrAlreadyBootstrapped
		}
		if err := u.repository.CreateBootstrap(transactionContext, organization, user, session); err != nil {
			return err
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: organization.ID, ActorID: user.ID,
			Action: "identity.bootstrap", ResourceType: "organization", ResourceID: organization.ID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{AccessToken: rawToken, ExpiresAt: session.ExpiresAt, User: user, Organization: organization}, nil
}

func (u *UseCase) Login(ctx context.Context, email, password, requestID string) (Credentials, error) {
	normalized, err := normalizeEmail(email)
	if err != nil {
		_ = u.passwords.Verify(password, u.passwords.DummyHash())
		return Credentials{}, ErrInvalidCredentials
	}
	if u.loginGuard == nil || u.loginLimit < 1 ||
		u.loginWindow <= 0 || u.maxSessions < 1 {
		return Credentials{}, ErrLoginGuardMissing
	}
	now := u.now().UTC()
	loginKey := loginAttemptKey(normalized)
	allowed, retryAt, err := u.loginGuard.ReserveLoginAttempt(
		ctx,
		loginKey,
		now,
		u.loginLimit,
		u.loginWindow,
	)
	if err != nil {
		return Credentials{}, err
	}
	if !allowed {
		_ = u.passwords.Verify(password, u.passwords.DummyHash())
		retryAfter := retryAt.Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return Credentials{}, &LoginRateLimitError{
			RetryAfter: retryAfter,
		}
	}
	user, err := u.repository.FindUserByEmail(ctx, normalized)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			_ = u.passwords.Verify(password, u.passwords.DummyHash())
			return Credentials{}, ErrInvalidCredentials
		}
		return Credentials{}, err
	}
	if user.Disabled {
		_ = u.passwords.Verify(password, u.passwords.DummyHash())
		return Credentials{}, ErrInvalidCredentials
	}
	if !u.passwords.Verify(password, user.PasswordHash) {
		return Credentials{}, ErrInvalidCredentials
	}
	if err := u.loginGuard.ResetLoginAttempts(ctx, loginKey); err != nil {
		return Credentials{}, err
	}
	sessionID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	rawToken, tokenHash, err := u.tokens.New()
	if err != nil {
		return Credentials{}, err
	}
	session := Session{
		ID: sessionID, UserID: user.ID, TokenHash: tokenHash,
		CreatedAt: now, ExpiresAt: now.Add(u.sessionTTL),
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if err := u.repository.CreateSession(
			transactionContext,
			session,
			user.PasswordHash,
			now,
			u.maxSessions,
		); err != nil {
			return err
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: user.OrganizationID, ActorID: user.ID,
			Action: "identity.login", ResourceType: "session", ResourceID: session.ID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{AccessToken: rawToken, ExpiresAt: session.ExpiresAt, User: user}, nil
}

// ChangePassword verifies the current secret, atomically rotates the hash and
// revokes every other Session. The authenticated Session remains valid so a
// successful response cannot strand the caller.
func (u *UseCase) ChangePassword(
	ctx context.Context,
	principal security.Principal,
	currentPassword, newPassword, requestID string,
) (int64, error) {
	if !principal.Valid() {
		return 0, security.ErrUnauthenticated
	}
	if err := ValidatePassword(newPassword); err != nil {
		return 0, err
	}
	user, err := u.repository.GetUserCredential(
		ctx, principal.OrganizationID, principal.UserID,
	)
	if err != nil {
		return 0, err
	}
	if !u.passwords.Verify(currentPassword, user.PasswordHash) {
		return 0, ErrCurrentPassword
	}
	if u.passwords.Verify(newPassword, user.PasswordHash) {
		return 0, ErrPasswordUnchanged
	}
	passwordHash, err := u.passwords.Hash(newPassword)
	if err != nil {
		return 0, err
	}
	auditID, err := u.newID()
	if err != nil {
		return 0, err
	}
	now := u.now().UTC()
	var revoked int64
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var changeErr error
		revoked, changeErr = u.repository.ChangePassword(
			transactionContext, principal.OrganizationID, principal.UserID,
			user.PasswordHash, passwordHash, principal.SessionID,
		)
		if changeErr != nil {
			return changeErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID,
			ActorID: principal.UserID, Action: "identity.password_changed",
			ResourceType: "user", ResourceID: principal.UserID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	return revoked, err
}

func (u *UseCase) UpdateProfile(
	ctx context.Context,
	principal security.Principal,
	displayName, locale, requestID string,
) (User, error) {
	if !principal.Valid() {
		return User{}, security.ErrUnauthenticated
	}
	displayName, err := normalizeDisplayName(displayName)
	if err != nil {
		return User{}, err
	}
	locale, err = normalizeLocale(locale)
	if err != nil {
		return User{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return User{}, err
	}
	now := u.now().UTC()
	var user User
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var updateErr error
		user, updateErr = u.repository.UpdateUserProfile(
			transactionContext, principal.OrganizationID, principal.UserID, displayName, locale,
		)
		if updateErr != nil {
			return updateErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.profile_update", ResourceType: "user", ResourceID: principal.UserID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	user.PasswordHash = ""
	return user, err
}

func (u *UseCase) ListSessions(
	ctx context.Context,
	principal security.Principal,
) ([]Session, error) {
	if !principal.Valid() {
		return nil, security.ErrUnauthenticated
	}
	items, err := u.repository.ListSessions(
		ctx,
		principal.UserID,
		u.now().UTC(),
	)
	for index := range items {
		items[index].TokenHash = ""
	}
	return items, err
}

func (u *UseCase) ListUserSessions(
	ctx context.Context, principal security.Principal, userID string,
) ([]Session, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return nil, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" || len(userID) > 128 || u.adminSessions == nil {
		return nil, ErrNotFound
	}
	if _, err := u.adminSessions.GetOrganizationUser(
		ctx, principal.OrganizationID, userID,
	); err != nil {
		return nil, err
	}
	items, err := u.adminSessions.ListSessions(ctx, userID, u.now().UTC())
	for index := range items {
		items[index].TokenHash = ""
	}
	return items, err
}

func (u *UseCase) RevokeUserSession(
	ctx context.Context, principal security.Principal, userID, sessionID, requestID string,
) error {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return err
	}
	userID, sessionID = strings.TrimSpace(userID), strings.TrimSpace(sessionID)
	if userID == "" || sessionID == "" || len(userID) > 128 || len(sessionID) > 128 ||
		u.adminSessions == nil {
		return ErrNotFound
	}
	if userID == principal.UserID && sessionID == principal.SessionID {
		return ErrCannotRevokeCurrent
	}
	if _, err := u.adminSessions.GetOrganizationUser(
		ctx, principal.OrganizationID, userID,
	); err != nil {
		return err
	}
	auditID, err := u.newID()
	if err != nil {
		return err
	}
	now := u.now().UTC()
	return u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if deleteErr := u.adminSessions.DeleteSession(transactionContext, sessionID, userID); deleteErr != nil {
			return deleteErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.session_revoke_admin", ResourceType: "session", ResourceID: sessionID,
			RequestID: requestID, CreatedAt: now,
		})
	})
}

func (u *UseCase) RevokeAllUserSessions(
	ctx context.Context, principal security.Principal, userID, requestID string,
) (int64, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return 0, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" || len(userID) > 128 || u.adminSessions == nil {
		return 0, ErrNotFound
	}
	if userID == principal.UserID {
		return 0, ErrCannotRevokeCurrent
	}
	if _, err := u.adminSessions.GetOrganizationUser(
		ctx, principal.OrganizationID, userID,
	); err != nil {
		return 0, err
	}
	auditID, err := u.newID()
	if err != nil {
		return 0, err
	}
	now := u.now().UTC()
	var revoked int64
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var deleteErr error
		revoked, deleteErr = u.adminSessions.DeleteUserSessions(transactionContext, userID)
		if deleteErr != nil {
			return deleteErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.session_revoke_all_admin", ResourceType: "user", ResourceID: userID,
			RequestID: requestID, CreatedAt: now,
		})
	})
	return revoked, err
}

func (u *UseCase) RevokeSession(
	ctx context.Context,
	principal security.Principal,
	sessionID, requestID string,
) error {
	if !principal.Valid() {
		return security.ErrUnauthenticated
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || len(sessionID) > 128 {
		return ErrNotFound
	}
	auditID, err := u.newID()
	if err != nil {
		return err
	}
	now := u.now().UTC()
	return u.transaction.WithinTransaction(
		ctx,
		func(transactionContext context.Context) error {
			if err := u.repository.DeleteSession(
				transactionContext,
				sessionID,
				principal.UserID,
			); err != nil {
				return err
			}
			return u.audit.Record(
				transactionContext,
				sharedaudit.Event{
					ID:             auditID,
					OrganizationID: principal.OrganizationID,
					ActorID:        principal.UserID,
					Action:         "identity.session.revoke",
					ResourceType:   "session",
					ResourceID:     sessionID,
					RequestID:      requestID,
					CreatedAt:      now,
				},
			)
		},
	)
}

func loginAttemptKey(normalizedEmail string) string {
	sum := sha256.Sum256([]byte(normalizedEmail))
	return hex.EncodeToString(sum[:])
}

func (u *UseCase) Authenticate(ctx context.Context, rawToken string) (security.Principal, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return security.Principal{}, security.ErrUnauthenticated
	}
	session, user, err := u.repository.FindSession(ctx, u.tokens.Hash(rawToken), u.now().UTC())
	if err != nil || user.Disabled {
		return security.Principal{}, security.ErrUnauthenticated
	}
	principal := security.Principal{
		UserID: user.ID, OrganizationID: user.OrganizationID, Email: user.Email,
		DisplayName: EffectiveDisplayName(user), Locale: user.Locale, Role: user.Role, SessionID: session.ID,
	}
	if !principal.Valid() {
		return security.Principal{}, security.ErrUnauthenticated
	}
	return principal, nil
}

// ResolveTerminalPrincipal revalidates the login session that was bound to a
// TerminalSession at creation. The terminal's one-time HttpOnly cookie is the
// handshake credential; the normal Bearer token is never copied into the
// WebSocket URL, subprotocol, or browser-visible storage.
func (u *UseCase) ResolveTerminalPrincipal(
	ctx context.Context,
	organizationID, userID, sessionID string,
) (security.Principal, error) {
	if u.adminSessions == nil || strings.TrimSpace(organizationID) == "" ||
		strings.TrimSpace(userID) == "" || strings.TrimSpace(sessionID) == "" {
		return security.Principal{}, security.ErrUnauthenticated
	}
	user, err := u.adminSessions.GetOrganizationUser(ctx, organizationID, userID)
	if err != nil || user.Disabled {
		return security.Principal{}, security.ErrUnauthenticated
	}
	sessions, err := u.adminSessions.ListSessions(ctx, userID, u.now().UTC())
	if err != nil {
		return security.Principal{}, security.ErrUnauthenticated
	}
	for _, session := range sessions {
		if session.ID != sessionID || session.UserID != userID {
			continue
		}
		principal := security.Principal{
			UserID: user.ID, OrganizationID: user.OrganizationID, Email: user.Email,
			DisplayName: EffectiveDisplayName(user), Locale: user.Locale, Role: user.Role, SessionID: session.ID,
		}
		if principal.Valid() {
			return principal, nil
		}
		break
	}
	return security.Principal{}, security.ErrUnauthenticated
}

func (u *UseCase) Logout(ctx context.Context, principal security.Principal, requestID string) error {
	if !principal.Valid() {
		return security.ErrUnauthenticated
	}
	auditID, err := u.newID()
	if err != nil {
		return err
	}
	now := u.now().UTC()
	return u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if err := u.repository.DeleteSession(transactionContext, principal.SessionID, principal.UserID); err != nil &&
			!errors.Is(err, ErrNotFound) {
			return err
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ActorID: principal.UserID,
			Action: "identity.logout", ResourceType: "session", ResourceID: principal.SessionID,
			RequestID: requestID, CreatedAt: now,
		})
	})
}
