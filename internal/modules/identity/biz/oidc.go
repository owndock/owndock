package biz

import (
	"context"
	"errors"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
)

var (
	ErrOIDCInvalid               = errors.New("OIDC login is invalid")
	ErrOIDCAccountNotProvisioned = errors.New("OIDC account is not provisioned")
	ErrOIDCIdentityConflict      = errors.New("OIDC identity is already bound")
)

type OIDCIdentity struct {
	ID             string
	Issuer         string
	Subject        string
	OrganizationID string
	UserID         string
	EmailAtBinding string
	CreatedAt      time.Time
}

type OIDCExchange struct {
	ID        string
	TokenHash string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time
}

type OIDCRepository interface {
	FindOIDCIdentity(context.Context, string, string) (OIDCIdentity, error)
	CreateOIDCIdentity(context.Context, OIDCIdentity) error
	CreateOIDCExchange(context.Context, OIDCExchange) error
	ConsumeOIDCExchange(context.Context, string, time.Time) (OIDCExchange, error)
}

type OIDCClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
}

type OIDCProvider interface {
	AuthorizationURL(context.Context, string, string, string) (string, error)
	Verify(context.Context, string, string, string) (OIDCClaims, error)
}

func (u *UseCase) PrepareOIDCLogin(ctx context.Context, issuer, subject, email string,
	emailVerified bool, requestID string) (string, error) {
	issuer, subject = strings.TrimSpace(issuer), strings.TrimSpace(subject)
	normalizedEmail, emailErr := normalizeEmail(email)
	if u == nil || u.oidc == nil || u.tokens == nil || u.newID == nil || u.now == nil ||
		u.oidcExchangeTTL < time.Minute || u.oidcExchangeTTL > 5*time.Minute ||
		issuer == "" || len(issuer) > 2048 || subject == "" || len(subject) > 255 ||
		strings.ContainsAny(subject, "\r\n\x00") || !emailVerified || emailErr != nil {
		return "", ErrOIDCInvalid
	}
	now := u.now().UTC()
	identity, err := u.oidc.FindOIDCIdentity(ctx, issuer, subject)
	createBinding := false
	var user User
	if err == nil {
		user, err = u.repository.GetUserCredential(ctx, identity.OrganizationID, identity.UserID)
	} else if errors.Is(err, ErrNotFound) {
		user, err = u.repository.FindUserByEmail(ctx, normalizedEmail)
		createBinding = err == nil
		if createBinding {
			identityID, idErr := u.newID()
			if idErr != nil {
				return "", idErr
			}
			identity = OIDCIdentity{
				ID: identityID, Issuer: issuer, Subject: subject,
				OrganizationID: user.OrganizationID, UserID: user.ID,
				EmailAtBinding: normalizedEmail, CreatedAt: now,
			}
		}
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrOIDCAccountNotProvisioned
		}
		return "", err
	}
	if user.Disabled {
		return "", ErrOIDCAccountNotProvisioned
	}
	rawToken, tokenHash, err := u.tokens.New()
	if err != nil {
		return "", err
	}
	exchangeID, err := u.newID()
	if err != nil {
		return "", err
	}
	exchange := OIDCExchange{
		ID: exchangeID, TokenHash: tokenHash, UserID: user.ID,
		CreatedAt: now, ExpiresAt: now.Add(u.oidcExchangeTTL),
	}
	var auditID string
	if createBinding {
		auditID, err = u.newID()
		if err != nil {
			return "", err
		}
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if createBinding {
			if createErr := u.oidc.CreateOIDCIdentity(transactionContext, identity); createErr != nil {
				return createErr
			}
		}
		if createErr := u.oidc.CreateOIDCExchange(transactionContext, exchange); createErr != nil {
			return createErr
		}
		if !createBinding {
			return nil
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: user.OrganizationID, ActorID: user.ID,
			Action: "identity.oidc_bind", ResourceType: "user", ResourceID: user.ID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

func (u *UseCase) CompleteOIDCLogin(ctx context.Context, rawExchange, requestID string) (Credentials, error) {
	rawExchange = strings.TrimSpace(rawExchange)
	if u == nil || u.oidc == nil || u.tokens == nil || u.newID == nil || u.now == nil ||
		u.maxSessions < 1 || len(rawExchange) < 32 || len(rawExchange) > 256 {
		return Credentials{}, ErrOIDCInvalid
	}
	now := u.now().UTC()
	sessionID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Credentials{}, err
	}
	rawSession, sessionHash, err := u.tokens.New()
	if err != nil {
		return Credentials{}, err
	}
	var user User
	session := Session{
		ID: sessionID, TokenHash: sessionHash, CreatedAt: now, ExpiresAt: now.Add(u.sessionTTL),
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		exchange, consumeErr := u.oidc.ConsumeOIDCExchange(transactionContext, u.tokens.Hash(rawExchange), now)
		if consumeErr != nil {
			return consumeErr
		}
		user, consumeErr = oidcUserByID(transactionContext, u.repository, exchange.UserID)
		if consumeErr != nil || user.Disabled {
			return ErrOIDCInvalid
		}
		session.UserID = user.ID
		if createErr := u.repository.CreateSession(transactionContext, session, user.PasswordHash, now, u.maxSessions); createErr != nil {
			return createErr
		}
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: user.OrganizationID, ActorID: user.ID,
			Action: "identity.oidc_login", ResourceType: "session", ResourceID: session.ID,
			RequestID: strings.TrimSpace(requestID), CreatedAt: now,
		})
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidCredentials) {
			return Credentials{}, ErrOIDCInvalid
		}
		return Credentials{}, err
	}
	user.PasswordHash = ""
	return Credentials{AccessToken: rawSession, ExpiresAt: session.ExpiresAt, User: user}, nil
}

// Repository intentionally has no unscoped GetUserByID method. OIDC exchanges
// therefore resolve the user through a small optional capability implemented by
// the identity repository, without widening every repository consumer.
type oidcUserRepository interface {
	GetOIDCUser(context.Context, string) (User, error)
}

func oidcUserByID(ctx context.Context, repository Repository, userID string) (User, error) {
	capability, ok := repository.(oidcUserRepository)
	if !ok {
		return User{}, ErrOIDCInvalid
	}
	return capability.GetOIDCUser(ctx, userID)
}
