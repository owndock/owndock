package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/identity/biz"
	identitydata "github.com/owndock/owndock/internal/modules/identity/data"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type oidcProviderStub struct {
	claims      biz.OIDCClaims
	state       string
	nonce       string
	verifier    string
	verifyCalls int
}

func (p *oidcProviderStub) AuthorizationURL(_ context.Context, state, nonce, verifier string) (string, error) {
	p.state, p.nonce, p.verifier = state, nonce, verifier
	return "https://idp.example.com/authorize?state=" + url.QueryEscape(state), nil
}

func (p *oidcProviderStub) Verify(_ context.Context, code, verifier, nonce string) (biz.OIDCClaims, error) {
	p.verifyCalls++
	if code != "authorization-code" || verifier != p.verifier || nonce != p.nonce {
		return biz.OIDCClaims{}, biz.ErrOIDCInvalid
	}
	return p.claims, nil
}

func TestOIDCFlowUsesSignedHTTPOnlyCookieAndOneTimeFragmentExchange(t *testing.T) {
	passwords, err := identitydata.NewPasswordHasher()
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := passwords.Hash("local-password-long-enough")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0).UTC()
	owner := biz.User{
		ID: "user-1", OrganizationID: "organization-1", Email: "owner@example.com",
		EmailNormalized: "owner@example.com", DisplayName: "Owner", PasswordHash: passwordHash, Role: "owner",
	}
	repository := &memoryIdentityRepository{
		user: owner, users: map[string]biz.User{owner.EmailNormalized: owner}, usersByID: map[string]biz.User{owner.ID: owner},
		sessions: map[string]biz.Session{}, oidcIdentities: map[string]biz.OIDCIdentity{}, oidcExchanges: map[string]biz.OIDCExchange{},
	}
	tokens := &testTokens{}
	sequence := 0
	useCase := biz.NewUseCase(repository, transaction.Passthrough{}, discardAudit{}, passwords, tokens,
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now }, time.Hour).
		WithSessionPolicy(10).
		WithOIDC(repository, 2*time.Minute)
	provider := &oidcProviderStub{claims: biz.OIDCClaims{
		Issuer: "https://idp.example.com", Subject: "subject-1", Email: owner.Email, EmailVerified: true,
	}}
	oidcHTTP, err := NewOIDCHTTP(useCase, provider, OIDCSettings{
		ProviderName: "Company SSO", Issuer: "https://idp.example.com",
		WebLoginURL: "https://owndock.example.com/login", SecureCookie: true,
		VerificationKey: []byte(strings.Repeat("k", 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	oidcHTTP.now = func() time.Time { return now }
	oidcHTTP.random = strings.NewReader(strings.Repeat("r", 96))
	handler := NewHTTP(useCase, func() (string, error) { return "bootstrap", nil }).WithOIDC(oidcHTTP)

	configuration := request(handler, http.MethodGet, "/api/v1/auth/oidc", "", "")
	if configuration.Code != http.StatusOK || !strings.Contains(configuration.Body.String(), `"provider_name":"Company SSO"`) ||
		configuration.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("OIDC configuration = %d %s", configuration.Code, configuration.Body.String())
	}
	start := request(handler, http.MethodGet, "/api/v1/auth/oidc/start", "", "")
	if start.Code != http.StatusFound || !strings.HasPrefix(start.Header().Get("Location"), "https://idp.example.com/authorize") {
		t.Fatalf("OIDC start = %d location=%q body=%s", start.Code, start.Header().Get("Location"), start.Body.String())
	}
	startCookies := start.Result().Cookies()
	if len(startCookies) != 1 || startCookies[0].Name != oidcFlowCookieName || !startCookies[0].HttpOnly ||
		!startCookies[0].Secure || startCookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("OIDC flow cookie = %+v", startCookies)
	}
	callbackRequest := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/oidc/callback?code=authorization-code&state="+url.QueryEscape(provider.state), nil)
	callbackRequest.AddCookie(startCookies[0])
	callback := httptest.NewRecorder()
	handler.ServeHTTP(callback, callbackRequest)
	if callback.Code != http.StatusFound || provider.verifyCalls != 1 ||
		!strings.HasPrefix(callback.Header().Get("Location"), "https://owndock.example.com/login#oidc=") {
		t.Fatalf("OIDC callback = %d location=%q calls=%d body=%s", callback.Code, callback.Header().Get("Location"), provider.verifyCalls, callback.Body.String())
	}
	location, err := url.Parse(callback.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	exchange := strings.TrimPrefix(location.Fragment, "oidc=")
	complete := request(handler, http.MethodPost, "/api/v1/auth/oidc/exchange", `{"token":"`+exchange+`"}`, "")
	if complete.Code != http.StatusOK || !strings.Contains(complete.Body.String(), `"access_token"`) ||
		complete.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("OIDC exchange = %d %s", complete.Code, complete.Body.String())
	}
	replay := request(handler, http.MethodPost, "/api/v1/auth/oidc/exchange", `{"token":"`+exchange+`"}`, "")
	if replay.Code != http.StatusUnauthorized || !strings.Contains(replay.Body.String(), "invalid_oidc_exchange") {
		t.Fatalf("OIDC replay = %d %s", replay.Code, replay.Body.String())
	}
}

func TestOIDCCallbackRejectsTamperedStateBeforeProviderExchange(t *testing.T) {
	useCase := biz.NewUseCase(&memoryIdentityRepository{}, transaction.Passthrough{}, discardAudit{}, nil, &testTokens{},
		func() (string, error) { return "id", nil }, func() time.Time { return time.Unix(1000, 0) }, time.Hour)
	provider := &oidcProviderStub{}
	oidcHTTP, err := NewOIDCHTTP(useCase, provider, OIDCSettings{
		ProviderName: "Company SSO", Issuer: "https://idp.example.com",
		WebLoginURL: "https://owndock.example.com/login", SecureCookie: true,
		VerificationKey: []byte(strings.Repeat("k", 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	oidcHTTP.now = func() time.Time { return time.Unix(1000, 0) }
	flow, err := oidcHTTP.encodeFlow(oidcFlowCookie{
		State: strings.Repeat("s", 43), Nonce: strings.Repeat("n", 43), Verifier: strings.Repeat("v", 43), IssuedAt: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=authorization-code&state=tampered", nil)
	request.AddCookie(&http.Cookie{Name: oidcFlowCookieName, Value: flow})
	response := httptest.NewRecorder()
	oidcHTTP.Callback(response, request)
	if response.Code != http.StatusFound || provider.verifyCalls != 0 ||
		response.Header().Get("Location") != "https://owndock.example.com/login#oidc_error=invalid_flow" {
		t.Fatalf("tampered callback = %d location=%q calls=%d", response.Code, response.Header().Get("Location"), provider.verifyCalls)
	}
}
