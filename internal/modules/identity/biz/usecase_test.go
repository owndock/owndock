package biz

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

func TestUserDisplayNameValidationAndFallback(t *testing.T) {
	now := time.Unix(100, 0)
	user, err := NewOwnerWithDisplayName(
		"user-1", "organization-1", "  王小明  ", "owner@example.com", "hash", now,
	)
	if err != nil || user.DisplayName != "王小明" || EffectiveDisplayName(user) != "王小明" {
		t.Fatalf("named owner = %+v, %v", user, err)
	}
	if _, err := NewOwnerWithDisplayName(
		"user-1", "organization-1", "A", "owner@example.com", "hash", now,
	); !errors.Is(err, ErrInvalidDisplayName) {
		t.Fatalf("short display name error = %v", err)
	}
	if EffectiveDisplayName(User{Email: "legacy@example.com"}) != "legacy@example.com" {
		t.Fatal("legacy user did not fall back to email")
	}
}

func TestBootstrapLoginAuthenticateAndLogout(t *testing.T) {
	repository := &fakeRepository{}
	audits := &fakeAudit{}
	ids := 0
	useCase := NewUseCase(
		repository,
		transaction.Passthrough{},
		audits,
		fakePasswords{},
		fakeTokens{},
		func() (string, error) {
			ids++
			return fmt.Sprintf("id-%d", ids), nil
		},
		func() time.Time { return time.Unix(100, 0) },
		time.Hour,
	).WithLoginProtection(
		&fakeLoginGuard{allowed: true},
		5,
		time.Minute,
	).WithSessionPolicy(10)

	credentials, err := useCase.Bootstrap(context.Background(), "Example Company", "OWNER@example.com", "long-enough-password", "request-1")
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	if credentials.User.Role != "owner" || credentials.User.Email != "owner@example.com" {
		t.Fatalf("credentials = %+v", credentials)
	}
	principal, err := useCase.Authenticate(context.Background(), credentials.AccessToken)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if principal.UserID != credentials.User.ID || principal.OrganizationID != credentials.Organization.ID {
		t.Fatalf("principal = %+v", principal)
	}
	settings, err := useCase.GetOrganization(context.Background(), principal)
	if err != nil || settings.Name != "Example Company" || settings.Version != 1 {
		t.Fatalf("GetOrganization() = %+v, %v", settings, err)
	}
	settings, err = useCase.UpdateOrganization(context.Background(), principal, "Platform Team", settings.Version, "request-settings")
	if err != nil || settings.Name != "Platform Team" || settings.Version != 2 || settings.UpdatedBy != principal.UserID {
		t.Fatalf("UpdateOrganization() = %+v, %v", settings, err)
	}
	if _, err := useCase.UpdateOrganization(context.Background(), principal, "Stale Team", 1, "request-stale"); !errors.Is(err, ErrOrganizationConflict) {
		t.Fatalf("stale UpdateOrganization() error = %v", err)
	}
	viewer := principal
	viewer.Role = security.RoleViewer
	if _, err := useCase.UpdateOrganization(context.Background(), viewer, "Denied Team", settings.Version, "request-denied"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer UpdateOrganization() error = %v", err)
	}
	if _, err := useCase.Bootstrap(context.Background(), "Other", "other@example.com", "long-enough-password", "request-2"); !errors.Is(err, ErrAlreadyBootstrapped) {
		t.Fatalf("second Bootstrap() error = %v", err)
	}
	if _, err := useCase.Login(context.Background(), "owner@example.com", "wrong-password", "request-3"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login() error = %v", err)
	}
	login, err := useCase.Login(context.Background(), "owner@example.com", "long-enough-password", "request-4")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	loginPrincipal, err := useCase.Authenticate(context.Background(), login.AccessToken)
	if err != nil {
		t.Fatalf("Authenticate(login token) error = %v", err)
	}
	if err := useCase.Logout(context.Background(), loginPrincipal, "request-5"); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	if _, err := useCase.Authenticate(context.Background(), login.AccessToken); err == nil {
		t.Fatal("logged-out token was accepted")
	}
	if len(audits.events) != 4 {
		t.Fatalf("audit event count = %d, want 4", len(audits.events))
	}
}

func TestChangePasswordKeepsCurrentSessionAndRevokesOthers(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	repository := &fakeRepository{
		user: User{ID: "user-1", OrganizationID: "organization-1",
			Email: "owner@example.com", EmailNormalized: "owner@example.com",
			PasswordHash: "hash:current-password", Role: security.RoleOwner},
		sessions: map[string]Session{
			"current-token": {ID: "session-current", UserID: "user-1", TokenHash: "current-token",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
			"other-token": {ID: "session-other", UserID: "user-1", TokenHash: "other-token",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		},
	}
	audits := &fakeAudit{}
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits,
		fakePasswords{}, fakeTokens{}, func() (string, error) { return "audit-1", nil },
		func() time.Time { return now }, time.Hour)
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1",
		Email: "owner@example.com", Role: security.RoleOwner, SessionID: "session-current"}
	revoked, err := useCase.ChangePassword(
		t.Context(), principal, "current-password", "replacement-password", "request-1",
	)
	if err != nil || revoked != 1 || repository.user.PasswordHash != "hash:replacement-password" ||
		len(repository.sessions) != 1 || repository.sessions["current-token"].ID != "session-current" {
		t.Fatalf("ChangePassword() = %d, %v; user=%+v sessions=%+v",
			revoked, err, repository.user, repository.sessions)
	}
	if len(audits.events) != 1 || audits.events[0].Action != "identity.password_changed" ||
		audits.events[0].ResourceID != "user-1" {
		t.Fatalf("password audit = %+v", audits.events)
	}
	if _, err := useCase.ChangePassword(
		t.Context(), principal, "current-password", "another-password", "request-2",
	); !errors.Is(err, ErrCurrentPassword) {
		t.Fatalf("old current password error = %v", err)
	}
	if _, err := useCase.ChangePassword(
		t.Context(), principal, "replacement-password", "replacement-password", "request-3",
	); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("unchanged password error = %v", err)
	}
}

func TestUpdateProfilePersistsAndAudits(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	repository := &fakeRepository{user: User{
		ID: "user-1", OrganizationID: "organization-1", Email: "owner@example.com",
		EmailNormalized: "owner@example.com", DisplayName: "Old Name", Role: security.RoleOwner,
	}}
	audits := &fakeAudit{}
	useCase := NewUseCase(
		repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { return "audit-1", nil }, func() time.Time { return now }, time.Hour,
	)
	principal := security.Principal{
		UserID: "user-1", OrganizationID: "organization-1", DisplayName: "Old Name",
		Role: security.RoleOwner, SessionID: "session-1",
	}
	user, err := useCase.UpdateProfile(t.Context(), principal, "  New Name  ", "zh-CN", "request-1")
	if err != nil || user.DisplayName != "New Name" || user.Locale != "zh-CN" ||
		repository.user.DisplayName != "New Name" || repository.user.Locale != "zh-CN" {
		t.Fatalf("UpdateProfile() = %+v, %v", user, err)
	}
	if len(audits.events) != 1 || audits.events[0].Action != "identity.profile_update" ||
		audits.events[0].ResourceID != "user-1" {
		t.Fatalf("profile audit = %+v", audits.events)
	}
	if _, err := useCase.UpdateProfile(t.Context(), principal, "New Name", "fr-FR", "request-2"); !errors.Is(err, ErrInvalidLocale) {
		t.Fatalf("invalid locale error = %v", err)
	}
}

func TestLoginProtectionUsesHashedKeyAndResetsAfterSuccess(
	t *testing.T,
) {
	repository := &fakeRepository{
		user: User{
			ID:              "user-1",
			OrganizationID:  "organization-1",
			Email:           "owner@example.com",
			EmailNormalized: "owner@example.com",
			PasswordHash:    "hash:correct-password",
			Role:            "owner",
		},
		sessions: make(map[string]Session),
	}
	guard := &fakeLoginGuard{
		allowed: false,
		retryAt: time.Unix(160, 0),
	}
	useCase := NewUseCase(
		repository,
		transaction.Passthrough{},
		&fakeAudit{},
		fakePasswords{},
		fakeTokens{},
		func() (string, error) { return "session-1", nil },
		func() time.Time { return time.Unix(100, 0) },
		time.Hour,
	).WithLoginProtection(guard, 5, time.Minute).
		WithSessionPolicy(10)

	_, loginError := useCase.Login(
		context.Background(),
		"OWNER@example.com",
		"correct-password",
		"request-1",
	)
	if !errors.Is(loginError, ErrLoginRateLimited) {
		t.Fatalf("rate-limited Login() error = %v", loginError)
	}
	var rateLimit *LoginRateLimitError
	if !errors.As(loginError, &rateLimit) ||
		rateLimit.RetryAfter != time.Minute {
		t.Fatalf("rate limit detail = %+v", rateLimit)
	}
	if guard.key == "owner@example.com" || len(guard.key) != 64 {
		t.Fatalf("login guard key = %q", guard.key)
	}

	guard.allowed = true
	if _, err := useCase.Login(
		context.Background(),
		"owner@example.com",
		"correct-password",
		"request-2",
	); err != nil {
		t.Fatalf("successful Login() error = %v", err)
	}
	if guard.resetKey != guard.key {
		t.Fatalf(
			"reset key = %q, reserve key = %q",
			guard.resetKey,
			guard.key,
		)
	}
}

func TestLoginFailsClosedWithoutProtection(t *testing.T) {
	repository := &fakeRepository{
		user: User{
			ID:              "user-1",
			OrganizationID:  "organization-1",
			Email:           "owner@example.com",
			EmailNormalized: "owner@example.com",
			PasswordHash:    "hash:correct-password",
			Role:            "owner",
		},
		sessions: make(map[string]Session),
	}
	useCase := NewUseCase(
		repository,
		transaction.Passthrough{},
		&fakeAudit{},
		fakePasswords{},
		fakeTokens{},
		func() (string, error) { return "session-1", nil },
		func() time.Time { return time.Unix(100, 0) },
		time.Hour,
	)
	if _, err := useCase.Login(
		context.Background(),
		"owner@example.com",
		"correct-password",
		"request",
	); !errors.Is(err, ErrLoginGuardMissing) {
		t.Fatalf("Login() without protection error = %v", err)
	}
}

func TestSessionGovernanceListsAndRevokesOnlyOwnedSession(t *testing.T) {
	now := time.Unix(100, 0)
	repository := &fakeRepository{
		user: User{
			ID:             "user-1",
			OrganizationID: "organization-1",
			Role:           "owner",
		},
		sessions: map[string]Session{
			"hash-current": {
				ID:        "session-current",
				UserID:    "user-1",
				TokenHash: "hash-current",
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			},
			"hash-other": {
				ID:        "session-other",
				UserID:    "other-user",
				TokenHash: "hash-other",
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			},
		},
	}
	audits := &fakeAudit{}
	useCase := NewUseCase(
		repository,
		transaction.Passthrough{},
		audits,
		fakePasswords{},
		fakeTokens{},
		func() (string, error) { return "audit-1", nil },
		func() time.Time { return now },
		time.Hour,
	)
	principal := security.Principal{
		UserID:         "user-1",
		OrganizationID: "organization-1",
		Role:           security.RoleOwner,
		SessionID:      "session-current",
	}
	sessions, err := useCase.ListSessions(
		context.Background(),
		principal,
	)
	if err != nil || len(sessions) != 1 ||
		sessions[0].ID != "session-current" {
		t.Fatalf("ListSessions() = %+v, %v", sessions, err)
	}
	if err := useCase.RevokeSession(
		context.Background(),
		principal,
		"session-other",
		"request-1",
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke another user's session error = %v", err)
	}
	if err := useCase.RevokeSession(
		context.Background(),
		principal,
		"session-current",
		"request-2",
	); err != nil {
		t.Fatalf("revoke own session error = %v", err)
	}
	if len(audits.events) != 1 ||
		audits.events[0].Action != "identity.session.revoke" {
		t.Fatalf("session revoke audits = %+v", audits.events)
	}
}

func TestInvitationCreatesViewerWithoutExposingTokenHash(t *testing.T) {
	now := time.Unix(100, 0)
	repository := &fakeRepository{
		user: User{ID: "owner-1", OrganizationID: "organization-1", Email: "owner@example.com",
			EmailNormalized: "owner@example.com", Role: security.RoleOwner},
		users:       make(map[string]User),
		invitations: make(map[string]Invitation),
		sessions:    make(map[string]Session),
	}
	repository.users[repository.user.EmailNormalized] = repository.user
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithSessionPolicy(10).
		WithInvitationPolicy(repository, 24*time.Hour)
	owner := security.Principal{UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-owner", Role: security.RoleOwner}
	credential, err := useCase.CreateInvitation(t.Context(), owner, "Member@Example.com", "request-create")
	if err != nil || len(credential.Token) < 32 || credential.Invitation.TokenHash != "" ||
		credential.Invitation.Email != "member@example.com" || credential.Invitation.Status != InvitationStatusActive {
		t.Fatalf("CreateInvitation() = %+v/%v", credential, err)
	}
	listed, err := useCase.ListInvitations(t.Context(), owner)
	if err != nil || len(listed) != 1 || listed[0].TokenHash != "" {
		t.Fatalf("ListInvitations() = %+v/%v", listed, err)
	}
	viewer := owner
	viewer.Role = security.RoleViewer
	if _, err := useCase.CreateInvitation(t.Context(), viewer, "other@example.com", "request-forbidden"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("Viewer CreateInvitation() error = %v", err)
	}
	accepted, err := useCase.AcceptInvitation(t.Context(), credential.Token,
		"member-long-password", "request-accept")
	if err != nil || accepted.User.Email != "member@example.com" ||
		accepted.User.Role != security.RoleViewer || accepted.User.PasswordHash != "" || accepted.AccessToken == "" {
		t.Fatalf("AcceptInvitation() = %+v/%v", accepted, err)
	}
	if _, err := useCase.AcceptInvitation(t.Context(), credential.Token,
		"another-long-password", "request-replay"); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("replayed invitation error = %v", err)
	}
	users, err := useCase.ListUsers(t.Context(), owner)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers() = %+v/%v", users, err)
	}
	for _, user := range users {
		if user.PasswordHash != "" {
			t.Fatalf("ListUsers() exposed password hash: %+v", user)
		}
	}
	if len(audits.events) != 2 || audits.events[0].Action != "identity.invitation_create" ||
		audits.events[1].Action != "identity.invitation_accept" {
		t.Fatalf("invitation audits = %+v", audits.events)
	}
}

func TestInvitationCanBeRevokedAndExpiredInvitationFailsClosed(t *testing.T) {
	now := time.Unix(100, 0)
	repository := &fakeRepository{user: User{ID: "owner-1", OrganizationID: "organization-1",
		EmailNormalized: "owner@example.com", Role: security.RoleOwner}, users: make(map[string]User),
		invitations: make(map[string]Invitation), sessions: make(map[string]Session)}
	repository.users["owner@example.com"] = repository.user
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, &fakeAudit{}, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).WithSessionPolicy(10).
		WithInvitationPolicy(repository, time.Minute)
	owner := security.Principal{UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-owner", Role: security.RoleOwner}
	credential, err := useCase.CreateInvitation(t.Context(), owner, "member@example.com", "request-create")
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := useCase.RevokeInvitation(t.Context(), owner, credential.Invitation.ID, "request-revoke")
	if err != nil || revoked.Status != InvitationStatusRevoked || revoked.TokenHash != "" {
		t.Fatalf("RevokeInvitation() = %+v/%v", revoked, err)
	}
	if _, err := useCase.AcceptInvitation(t.Context(), credential.Token,
		"member-long-password", "request-revoked"); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("revoked invitation error = %v", err)
	}
	expired, err := NewInvitation("expired-1", "organization-1", "expired@example.com",
		"hash:expired-invitation-token-0123456789", "owner-1", now.Add(-2*time.Minute), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	repository.invitations[expired.ID] = expired
	if _, err := useCase.AcceptInvitation(t.Context(), "expired-invitation-token-0123456789",
		"member-long-password", "request-expired"); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expired invitation error = %v", err)
	}
}

func TestPasswordResetIsOneTimeAndRevokesEverySession(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	member := User{ID: "member", OrganizationID: "organization", Email: "member@example.com",
		EmailNormalized: "member@example.com", PasswordHash: "hash:old-password-long", Role: security.RoleViewer}
	repository := &fakeRepository{
		user: member, users: map[string]User{member.EmailNormalized: member},
		resets: make(map[string]PasswordReset), sessions: map[string]Session{
			"one": {ID: "session-one", UserID: member.ID, TokenHash: "one", ExpiresAt: now.Add(time.Hour)},
			"two": {ID: "session-two", UserID: member.ID, TokenHash: "two", ExpiresAt: now.Add(time.Hour)},
		},
	}
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithAdministrativeSessions(repository).
		WithPasswordResetPolicy(repository, 30*time.Minute)
	owner := security.Principal{UserID: "owner", OrganizationID: "organization",
		SessionID: "owner-session", Role: security.RoleOwner}
	credential, err := useCase.CreatePasswordReset(t.Context(), owner, member.ID, "create")
	if err != nil || credential.Token == "" || credential.Reset.TokenHash != "" ||
		credential.Reset.ExpiresAt != now.Add(30*time.Minute) {
		t.Fatalf("CreatePasswordReset() = %+v/%v", credential, err)
	}
	revoked, err := useCase.CompletePasswordReset(t.Context(), credential.Token,
		"new-password-long", "complete")
	if err != nil || revoked != 2 || repository.user.PasswordHash != "hash:new-password-long" ||
		len(repository.sessions) != 0 {
		t.Fatalf("CompletePasswordReset() = %d/%v; user=%+v sessions=%+v", revoked, err, repository.user, repository.sessions)
	}
	if _, err := useCase.CompletePasswordReset(t.Context(), credential.Token,
		"another-password-long", "replay"); !errors.Is(err, ErrInvalidPasswordReset) {
		t.Fatalf("replayed reset error = %v", err)
	}
	if len(audits.events) != 2 || audits.events[0].Action != "identity.password_reset_create" ||
		audits.events[1].Action != "identity.password_reset_complete" {
		t.Fatalf("password reset audits = %+v", audits.events)
	}
}

func TestOperatorPasswordResetOnlyTargetsOwnerAndUsesDistinctAuditActor(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	owner := User{ID: "owner", OrganizationID: "organization", Email: "owner@example.com",
		EmailNormalized: "owner@example.com", PasswordHash: "hash:old-password-long", Role: security.RoleOwner}
	member := User{ID: "member", OrganizationID: "organization", Email: "member@example.com",
		EmailNormalized: "member@example.com", PasswordHash: "hash:member-password", Role: security.RoleViewer}
	repository := &fakeRepository{user: owner, users: map[string]User{
		owner.EmailNormalized: owner, member.EmailNormalized: member,
	}, resets: make(map[string]PasswordReset)}
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithPasswordResetPolicy(repository, 30*time.Minute)

	credential, err := useCase.CreateOperatorPasswordReset(
		t.Context(), " OWNER@example.com ", "operator-request",
	)
	if err != nil || credential.Token == "" || credential.Reset.UserID != owner.ID ||
		credential.Reset.CreatedBy != "system:operator-recovery" || credential.Reset.TokenHash != "" {
		t.Fatalf("CreateOperatorPasswordReset() = %+v/%v", credential, err)
	}
	if len(audits.events) != 1 ||
		audits.events[0].Action != "identity.password_reset_operator_create" ||
		audits.events[0].ActorID != "system:operator-recovery" ||
		audits.events[0].ResourceID != owner.ID {
		t.Fatalf("operator reset audit = %+v", audits.events)
	}
	if _, err := useCase.CreateOperatorPasswordReset(
		t.Context(), member.Email, "member-request",
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-owner operator reset error = %v", err)
	}
}

type fakeRepository struct {
	organization Organization
	user         User
	users        map[string]User
	invitations  map[string]Invitation
	resets       map[string]PasswordReset
	sessions     map[string]Session
}

func (r *fakeRepository) CreatePasswordReset(_ context.Context, item PasswordReset) (PasswordReset, error) {
	if r.resets == nil {
		r.resets = make(map[string]PasswordReset)
	}
	for id, current := range r.resets {
		if current.UserID == item.UserID && current.Status == PasswordResetStatusActive {
			current.Status, current.TokenHash = PasswordResetStatusRevoked, ""
			r.resets[id] = current
		}
	}
	r.resets[item.ID] = item
	return item, nil
}

func (r *fakeRepository) FindPasswordResetByTokenHash(_ context.Context, tokenHash string,
	now time.Time) (PasswordReset, error) {
	for _, item := range r.resets {
		if item.TokenHash == tokenHash && item.Status == PasswordResetStatusActive && item.ExpiresAt.After(now) {
			return item, nil
		}
	}
	return PasswordReset{}, ErrInvalidPasswordReset
}

func (r *fakeRepository) ConsumePasswordReset(_ context.Context, consumed PasswordReset,
	expectedVersion uint64, expectedPasswordHash, newPasswordHash string) (int64, error) {
	current, ok := r.resets[consumed.ID]
	if !ok || current.Status != PasswordResetStatusActive || current.Version != expectedVersion ||
		r.user.PasswordHash != expectedPasswordHash {
		return 0, ErrInvalidPasswordReset
	}
	r.resets[consumed.ID] = consumed
	r.user.PasswordHash = newPasswordHash
	r.users[r.user.EmailNormalized] = r.user
	return r.DeleteUserSessions(context.Background(), consumed.UserID)
}

func (r *fakeRepository) HasUsers(context.Context) (bool, error) {
	return r.user.ID != "", nil
}

func (r *fakeRepository) CreateBootstrap(_ context.Context, organization Organization, user User, session Session) error {
	r.organization = organization
	r.user = user
	r.sessions = map[string]Session{session.TokenHash: session}
	return nil
}

func (r *fakeRepository) GetOrganization(_ context.Context, organizationID string) (Organization, error) {
	if r.organization.ID != organizationID {
		return Organization{}, ErrNotFound
	}
	return r.organization, nil
}

func (r *fakeRepository) UpdateOrganization(_ context.Context, item Organization, expectedVersion uint64) (Organization, error) {
	if r.organization.ID != item.ID || r.organization.Version != expectedVersion {
		return Organization{}, ErrOrganizationConflict
	}
	r.organization = item
	return item, nil
}

func (r *fakeRepository) FindUserByEmail(_ context.Context, email string) (User, error) {
	if user, ok := r.users[email]; ok {
		return user, nil
	}
	if r.user.EmailNormalized != email {
		return User{}, ErrNotFound
	}
	return r.user, nil
}

func (r *fakeRepository) ListUsers(_ context.Context, organizationID string) ([]User, error) {
	result := make([]User, 0, len(r.users))
	for _, user := range r.users {
		if user.OrganizationID == organizationID {
			user.PasswordHash = ""
			result = append(result, user)
		}
	}
	return result, nil
}

func (r *fakeRepository) GetOrganizationUser(_ context.Context, organizationID, userID string) (User, error) {
	if r.user.ID == userID && r.user.OrganizationID == organizationID {
		item := r.user
		item.PasswordHash = ""
		return item, nil
	}
	for _, user := range r.users {
		if user.ID == userID && user.OrganizationID == organizationID {
			user.PasswordHash = ""
			return user, nil
		}
	}
	return User{}, ErrNotFound
}

func (r *fakeRepository) CreateInvitation(_ context.Context, item Invitation) (Invitation, error) {
	if r.invitations == nil {
		r.invitations = make(map[string]Invitation)
	}
	r.invitations[item.ID] = item
	return item, nil
}

func (r *fakeRepository) ListInvitations(_ context.Context, organizationID string) ([]Invitation, error) {
	var result []Invitation
	for _, item := range r.invitations {
		if item.OrganizationID == organizationID {
			result = append(result, item.Safe())
		}
	}
	return result, nil
}

func (r *fakeRepository) GetInvitation(_ context.Context, organizationID, invitationID string) (Invitation, error) {
	item, ok := r.invitations[invitationID]
	if !ok || item.OrganizationID != organizationID {
		return Invitation{}, ErrNotFound
	}
	return item, nil
}

func (r *fakeRepository) FindInvitationByTokenHash(_ context.Context, tokenHash string, now time.Time) (Invitation, error) {
	for _, item := range r.invitations {
		if item.TokenHash == tokenHash && item.Status == InvitationStatusActive && item.ExpiresAt.After(now) {
			return item, nil
		}
	}
	return Invitation{}, ErrInvalidInvitation
}

func (r *fakeRepository) AcceptInvitation(_ context.Context, accepted Invitation,
	expectedVersion uint64, user User, session Session) error {
	current, ok := r.invitations[accepted.ID]
	if !ok || current.Version != expectedVersion || current.Status != InvitationStatusActive {
		return ErrInvalidInvitation
	}
	if _, exists := r.users[user.EmailNormalized]; exists {
		return ErrUserAlreadyExists
	}
	r.invitations[accepted.ID] = accepted
	r.users[user.EmailNormalized] = user
	r.user = user
	if r.sessions == nil {
		r.sessions = make(map[string]Session)
	}
	r.sessions[session.TokenHash] = session
	return nil
}

func (r *fakeRepository) RevokeInvitation(_ context.Context, revoked Invitation,
	expectedVersion uint64) (Invitation, error) {
	current, ok := r.invitations[revoked.ID]
	if !ok || current.Version != expectedVersion || current.Status != InvitationStatusActive {
		return Invitation{}, ErrInvalidInvitation
	}
	r.invitations[revoked.ID] = revoked
	return revoked, nil
}

func (r *fakeRepository) CreateSession(
	_ context.Context,
	session Session,
	_ string,
	_ time.Time,
	_ int,
) error {
	if r.user.Disabled {
		return ErrInvalidCredentials
	}
	r.sessions[session.TokenHash] = session
	return nil
}

func (r *fakeRepository) GetUserCredential(
	_ context.Context, organizationID, userID string,
) (User, error) {
	if r.user.ID != userID || r.user.OrganizationID != organizationID {
		return User{}, ErrNotFound
	}
	return r.user, nil
}

func (r *fakeRepository) GetOIDCUser(_ context.Context, userID string) (User, error) {
	if r.user.ID == userID {
		return r.user, nil
	}
	for _, user := range r.users {
		if user.ID == userID {
			return user, nil
		}
	}
	return User{}, ErrNotFound
}

func (r *fakeRepository) UpdateUserProfile(
	_ context.Context, organizationID, userID, displayName, locale string,
) (User, error) {
	if r.user.ID != userID || r.user.OrganizationID != organizationID {
		return User{}, ErrNotFound
	}
	r.user.DisplayName = displayName
	if locale != "" {
		r.user.Locale = locale
	}
	return r.user, nil
}

func (r *fakeRepository) ChangePassword(
	_ context.Context,
	organizationID, userID, expectedHash, newHash, currentSessionID string,
) (int64, error) {
	if r.user.ID != userID || r.user.OrganizationID != organizationID ||
		r.user.PasswordHash != expectedHash {
		return 0, ErrPasswordConflict
	}
	r.user.PasswordHash = newHash
	var revoked int64
	for tokenHash, session := range r.sessions {
		if session.UserID == userID && session.ID != currentSessionID {
			delete(r.sessions, tokenHash)
			revoked++
		}
	}
	return revoked, nil
}

func (r *fakeRepository) FindSession(_ context.Context, tokenHash string, now time.Time) (Session, User, error) {
	session, ok := r.sessions[tokenHash]
	if !ok || !session.ExpiresAt.After(now) {
		return Session{}, User{}, ErrNotFound
	}
	return session, r.user, nil
}

func (r *fakeRepository) ListSessions(
	_ context.Context,
	userID string,
	now time.Time,
) ([]Session, error) {
	var result []Session
	for _, session := range r.sessions {
		if session.UserID == userID && session.ExpiresAt.After(now) {
			result = append(result, session)
		}
	}
	return result, nil
}

func (r *fakeRepository) DeleteSession(_ context.Context, sessionID, userID string) error {
	for hash, session := range r.sessions {
		if session.ID == sessionID && session.UserID == userID {
			delete(r.sessions, hash)
			return nil
		}
	}
	return ErrNotFound
}

func (r *fakeRepository) DeleteUserSessions(_ context.Context, userID string) (int64, error) {
	var deleted int64
	for hash, session := range r.sessions {
		if session.UserID == userID {
			delete(r.sessions, hash)
			deleted++
		}
	}
	return deleted, nil
}

func (r *fakeRepository) SetUserDisabled(_ context.Context, organizationID, userID,
	actorID string, now time.Time, disabled bool) (User, int64, error) {
	var item User
	if r.user.ID == userID && r.user.OrganizationID == organizationID {
		item = r.user
	} else {
		for _, candidate := range r.users {
			if candidate.ID == userID && candidate.OrganizationID == organizationID {
				item = candidate
				break
			}
		}
	}
	if item.ID == "" || item.Role == security.RoleOwner || item.Disabled == disabled {
		return User{}, 0, ErrUserStatusConflict
	}
	item.Disabled = disabled
	if disabled {
		item.DisabledBy, item.DisabledAt = actorID, now.UTC()
	} else {
		item.DisabledBy, item.DisabledAt = "", time.Time{}
	}
	if r.user.ID == item.ID {
		r.user = item
	}
	if r.users == nil {
		r.users = make(map[string]User)
	}
	r.users[item.EmailNormalized] = item
	if !disabled {
		return item, 0, nil
	}
	for id, reset := range r.resets {
		if reset.UserID == userID && reset.Status == PasswordResetStatusActive {
			reset.Status, reset.TokenHash = PasswordResetStatusRevoked, ""
			r.resets[id] = reset
		}
	}
	revoked, err := r.DeleteUserSessions(context.Background(), userID)
	return item, revoked, err
}

func TestAdministrativeSessionGovernance(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	repository := &fakeRepository{
		user: User{ID: "owner", OrganizationID: "organization", Email: "owner@example.com",
			EmailNormalized: "owner@example.com", Role: security.RoleOwner},
		users: map[string]User{
			"member@example.com": {ID: "member", OrganizationID: "organization",
				Email: "member@example.com", EmailNormalized: "member@example.com",
				PasswordHash: "secret-hash", Role: security.RoleViewer},
			"foreign@example.com": {ID: "foreign", OrganizationID: "other",
				Email: "foreign@example.com", EmailNormalized: "foreign@example.com", Role: security.RoleViewer},
		},
		sessions: map[string]Session{
			"owner-hash":  {ID: "owner-session", UserID: "owner", TokenHash: "owner-hash", ExpiresAt: now.Add(time.Hour)},
			"member-hash": {ID: "member-session", UserID: "member", TokenHash: "member-hash", ExpiresAt: now.Add(time.Hour)},
			"member-hash-2": {ID: "member-session-2", UserID: "member", TokenHash: "member-hash-2",
				ExpiresAt: now.Add(time.Hour)},
		},
	}
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("audit-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).WithAdministrativeSessions(repository)
	owner := security.Principal{UserID: "owner", OrganizationID: "organization",
		SessionID: "owner-session", Role: security.RoleOwner}

	sessions, err := useCase.ListUserSessions(t.Context(), owner, "member")
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ListUserSessions() = %+v/%v", sessions, err)
	}
	for _, session := range sessions {
		if session.TokenHash != "" {
			t.Fatalf("ListUserSessions() exposed token hash: %+v", session)
		}
	}
	terminalPrincipal, err := useCase.ResolveTerminalPrincipal(
		t.Context(), "organization", "member", "member-session",
	)
	if err != nil || terminalPrincipal.UserID != "member" ||
		terminalPrincipal.OrganizationID != "organization" ||
		terminalPrincipal.SessionID != "member-session" ||
		terminalPrincipal.Role != security.RoleViewer {
		t.Fatalf("ResolveTerminalPrincipal() = %+v/%v", terminalPrincipal, err)
	}
	if _, err := useCase.ListUserSessions(t.Context(), owner, "foreign"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-organization ListUserSessions() error = %v", err)
	}
	if err := useCase.RevokeUserSession(t.Context(), owner, "member", "member-session", "request-1"); err != nil {
		t.Fatalf("RevokeUserSession() error = %v", err)
	}
	if _, err := useCase.ResolveTerminalPrincipal(
		t.Context(), "organization", "member", "member-session",
	); !errors.Is(err, security.ErrUnauthenticated) {
		t.Fatalf("revoked terminal login session error = %v", err)
	}
	revoked, err := useCase.RevokeAllUserSessions(t.Context(), owner, "member", "request-2")
	if err != nil || revoked != 1 {
		t.Fatalf("RevokeAllUserSessions() = %d/%v", revoked, err)
	}
	if len(audits.events) != 2 || audits.events[0].Action != "identity.session_revoke_admin" ||
		audits.events[1].Action != "identity.session_revoke_all_admin" {
		t.Fatalf("audits = %+v", audits.events)
	}
	if _, err := useCase.RevokeAllUserSessions(t.Context(), owner, "owner", "self"); !errors.Is(err, ErrCannotRevokeCurrent) {
		t.Fatalf("self RevokeAllUserSessions() error = %v", err)
	}
	viewer := security.Principal{UserID: "member", OrganizationID: "organization",
		SessionID: "viewer-session", Role: security.RoleViewer}
	if _, err := useCase.ListUserSessions(t.Context(), viewer, "member"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer ListUserSessions() error = %v", err)
	}
}

func TestOwnerCanDisableAndEnableMember(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	member := User{ID: "member", OrganizationID: "organization", Email: "member@example.com",
		EmailNormalized: "member@example.com", PasswordHash: "hash:member-password", Role: security.RoleViewer}
	repository := &fakeRepository{user: member, users: map[string]User{member.EmailNormalized: member},
		resets: map[string]PasswordReset{"reset": {ID: "reset", OrganizationID: "organization", UserID: member.ID,
			TokenHash: "reset-hash", Status: PasswordResetStatusActive, Version: 1,
			CreatedBy: "owner", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}}, sessions: map[string]Session{
			"one": {ID: "session-one", UserID: member.ID, TokenHash: "one", ExpiresAt: now.Add(time.Hour)},
			"two": {ID: "session-two", UserID: member.ID, TokenHash: "two", ExpiresAt: now.Add(time.Hour)},
		}}
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("audit-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithLoginProtection(&fakeLoginGuard{allowed: true}, 5, time.Minute).
		WithSessionPolicy(10).
		WithAdministrativeSessions(repository).
		WithPasswordResetPolicy(repository, 30*time.Minute)
	owner := security.Principal{UserID: "owner", OrganizationID: "organization",
		SessionID: "owner-session", Role: security.RoleOwner}

	disabled, revoked, err := useCase.DisableUser(t.Context(), owner, member.ID, "disable")
	if err != nil || !disabled.Disabled || disabled.DisabledBy != owner.UserID ||
		disabled.DisabledAt != now || revoked != 2 || len(repository.sessions) != 0 {
		t.Fatalf("DisableUser() = %+v/%d/%v; sessions=%+v", disabled, revoked, err, repository.sessions)
	}
	if reset := repository.resets["reset"]; reset.Status != PasswordResetStatusRevoked || reset.TokenHash != "" {
		t.Fatalf("disabled user reset = %+v", reset)
	}
	if _, err := useCase.Login(t.Context(), member.Email, "member-password", "login"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled member Login() error = %v", err)
	}
	if _, err := useCase.CreatePasswordReset(t.Context(), owner, member.ID, "reset"); !errors.Is(err, ErrUserStatusConflict) {
		t.Fatalf("disabled member password reset error = %v", err)
	}
	enabled, err := useCase.EnableUser(t.Context(), owner, member.ID, "enable")
	if err != nil || enabled.Disabled || enabled.DisabledBy != "" || !enabled.DisabledAt.IsZero() {
		t.Fatalf("EnableUser() = %+v/%v", enabled, err)
	}
	if len(audits.events) != 2 || audits.events[0].Action != "identity.user_disable" ||
		audits.events[1].Action != "identity.user_enable" {
		t.Fatalf("user lifecycle audits = %+v", audits.events)
	}
	ownerUser := member
	ownerUser.ID, ownerUser.Role = owner.UserID, security.RoleOwner
	repository.user = ownerUser
	repository.users[ownerUser.EmailNormalized] = ownerUser
	if _, _, err := useCase.DisableUser(t.Context(), owner, owner.UserID, "self"); !errors.Is(err, ErrCannotDisableOwner) {
		t.Fatalf("owner DisableUser() error = %v", err)
	}
}

type fakePasswords struct{}

func (fakePasswords) Hash(value string) (string, error) { return "hash:" + value, nil }
func (fakePasswords) Verify(value, encoded string) bool { return encoded == "hash:"+value }
func (fakePasswords) DummyHash() string                 { return "hash:dummy-password" }

type fakeTokens struct{}

func (fakeTokens) New() (string, string, error) {
	return "raw-token-012345678901234567890123456789", "hash:raw-token-012345678901234567890123456789", nil
}
func (fakeTokens) Hash(value string) string { return "hash:" + value }

type fakeAudit struct {
	events []sharedaudit.Event
}

type fakeLoginGuard struct {
	allowed  bool
	retryAt  time.Time
	key      string
	resetKey string
}

func (g *fakeLoginGuard) ReserveLoginAttempt(
	_ context.Context,
	key string,
	_ time.Time,
	_ int,
	_ time.Duration,
) (bool, time.Time, error) {
	g.key = key
	return g.allowed, g.retryAt, nil
}

func (g *fakeLoginGuard) ResetLoginAttempts(
	_ context.Context,
	key string,
) error {
	g.resetKey = key
	return nil
}

func (a *fakeAudit) Record(_ context.Context, event sharedaudit.Event) error {
	a.events = append(a.events, event)
	return nil
}

func TestTerminalVerificationUsesCurrentAccountAndLimitsAttempts(t *testing.T) {
	p := security.Principal{Role: security.RoleOwner, OrganizationID: "org", UserID: "user", SessionID: "session"}
	repo := &fakeRepository{user: User{ID: "user", OrganizationID: "org", PasswordHash: "hash:correct"}}
	guard := &fakeLoginGuard{allowed: true}
	u := &UseCase{repository: repo, loginGuard: guard, loginLimit: 3, loginWindow: time.Minute, now: time.Now, passwords: fakePasswords{}}
	if u.VerifyTerminalPassword(t.Context(), p, "wrong", func() error { return nil }) == nil || guard.resetKey != "" {
		t.Fatal("bad password accepted")
	}
	guard.allowed = false
	if u.VerifyTerminalPassword(t.Context(), p, "correct", func() error { return nil }) == nil {
		t.Fatal("rate limit ignored")
	}
	guard.allowed = true
	if u.VerifyTerminalPassword(t.Context(), p, "correct", func() error { return nil }) != nil || guard.resetKey != guard.key || len(repo.sessions) != 0 {
		t.Fatal("verification created a login or failed")
	}
	repo.user.Disabled = true
	if u.VerifyTerminalPassword(t.Context(), p, "correct", func() error { return nil }) == nil {
		t.Fatal("disabled user accepted")
	}
}
