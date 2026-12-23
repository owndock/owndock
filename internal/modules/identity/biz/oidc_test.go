package biz

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type fakeOIDCRepository struct {
	identities map[string]OIDCIdentity
	exchanges  map[string]OIDCExchange
}

func (r *fakeOIDCRepository) FindOIDCIdentity(_ context.Context, issuer, subject string) (OIDCIdentity, error) {
	item, ok := r.identities[issuer+"\x00"+subject]
	if !ok {
		return OIDCIdentity{}, ErrNotFound
	}
	return item, nil
}

func (r *fakeOIDCRepository) CreateOIDCIdentity(_ context.Context, item OIDCIdentity) error {
	if r.identities == nil {
		r.identities = make(map[string]OIDCIdentity)
	}
	key := item.Issuer + "\x00" + item.Subject
	if _, exists := r.identities[key]; exists {
		return ErrOIDCIdentityConflict
	}
	for _, current := range r.identities {
		if current.Issuer == item.Issuer && current.UserID == item.UserID {
			return ErrOIDCIdentityConflict
		}
	}
	r.identities[key] = item
	return nil
}

func (r *fakeOIDCRepository) CreateOIDCExchange(_ context.Context, item OIDCExchange) error {
	if r.exchanges == nil {
		r.exchanges = make(map[string]OIDCExchange)
	}
	r.exchanges[item.TokenHash] = item
	return nil
}

func (r *fakeOIDCRepository) ConsumeOIDCExchange(_ context.Context, tokenHash string, now time.Time) (OIDCExchange, error) {
	item, ok := r.exchanges[tokenHash]
	if !ok || !item.ExpiresAt.After(now) || !item.UsedAt.IsZero() {
		return OIDCExchange{}, ErrOIDCInvalid
	}
	delete(r.exchanges, tokenHash)
	item.TokenHash, item.UsedAt = "", now
	return item, nil
}

func TestOIDCLoginBindsOnlyAProvisionedVerifiedUserAndUsesOneTimeExchange(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	user := User{
		ID: "user-1", OrganizationID: "organization-1", Email: "owner@example.com",
		EmailNormalized: "owner@example.com", PasswordHash: "hash:local-password", Role: security.RoleOwner,
	}
	repository := &fakeRepository{user: user, users: map[string]User{user.EmailNormalized: user}, sessions: map[string]Session{}}
	oidcRepository := &fakeOIDCRepository{}
	audits := &fakeAudit{}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, audits, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithSessionPolicy(10).
		WithOIDC(oidcRepository, 2*time.Minute)

	if _, err := useCase.PrepareOIDCLogin(t.Context(), "https://idp.example.com", "subject-1",
		"owner@example.com", false, "unverified"); !errors.Is(err, ErrOIDCInvalid) {
		t.Fatalf("unverified email error = %v", err)
	}
	if _, err := useCase.PrepareOIDCLogin(t.Context(), "https://idp.example.com", "subject-1",
		"missing@example.com", true, "missing"); !errors.Is(err, ErrOIDCAccountNotProvisioned) {
		t.Fatalf("unprovisioned account error = %v", err)
	}
	exchange, err := useCase.PrepareOIDCLogin(t.Context(), "https://idp.example.com", "subject-1",
		"OWNER@example.com", true, "bind")
	if err != nil || exchange == "" || len(oidcRepository.identities) != 1 || len(oidcRepository.exchanges) != 1 {
		t.Fatalf("PrepareOIDCLogin() = %q, %v; identities=%+v exchanges=%+v", exchange, err, oidcRepository.identities, oidcRepository.exchanges)
	}
	credentials, err := useCase.CompleteOIDCLogin(t.Context(), exchange, "login")
	if err != nil || credentials.User.ID != user.ID || credentials.AccessToken == "" || len(repository.sessions) != 1 {
		t.Fatalf("CompleteOIDCLogin() = %+v, %v; sessions=%+v", credentials, err, repository.sessions)
	}
	if _, err := useCase.CompleteOIDCLogin(t.Context(), exchange, "replay"); !errors.Is(err, ErrOIDCInvalid) {
		t.Fatalf("replayed exchange error = %v", err)
	}
	if len(audits.events) != 2 || audits.events[0].Action != "identity.oidc_bind" ||
		audits.events[1].Action != "identity.oidc_login" {
		t.Fatalf("OIDC audits = %+v", audits.events)
	}
}

func TestKnownOIDCSubjectSurvivesProviderEmailChangeButDisabledUserFailsClosed(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	user := User{
		ID: "user-1", OrganizationID: "organization-1", Email: "owner@example.com",
		EmailNormalized: "owner@example.com", PasswordHash: "hash:local-password", Role: security.RoleOwner,
	}
	repository := &fakeRepository{user: user, users: map[string]User{user.EmailNormalized: user}, sessions: map[string]Session{}}
	oidcRepository := &fakeOIDCRepository{identities: map[string]OIDCIdentity{
		"https://idp.example.com\x00subject-1": {
			ID: "identity-1", Issuer: "https://idp.example.com", Subject: "subject-1",
			OrganizationID: user.OrganizationID, UserID: user.ID, EmailAtBinding: user.Email,
		},
	}}
	sequence := 0
	useCase := NewUseCase(repository, transaction.Passthrough{}, &fakeAudit{}, fakePasswords{}, fakeTokens{},
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithSessionPolicy(10).
		WithOIDC(oidcRepository, 2*time.Minute)
	if _, err := useCase.PrepareOIDCLogin(t.Context(), "https://idp.example.com", "subject-1",
		"renamed@example.com", true, "known"); err != nil {
		t.Fatalf("known subject after email change error = %v", err)
	}
	repository.user.Disabled = true
	if _, err := useCase.PrepareOIDCLogin(t.Context(), "https://idp.example.com", "subject-1",
		"renamed@example.com", true, "disabled"); !errors.Is(err, ErrOIDCAccountNotProvisioned) {
		t.Fatalf("disabled OIDC user error = %v", err)
	}
}
