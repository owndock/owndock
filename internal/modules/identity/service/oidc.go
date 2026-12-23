package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/identity/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
)

const (
	oidcFlowCookieName = "owndock_oidc_flow"
	oidcFlowTTL        = 10 * time.Minute
)

type OIDCSettings struct {
	ProviderName    string
	Issuer          string
	WebLoginURL     string
	SecureCookie    bool
	VerificationKey []byte
}

type OIDCHTTP struct {
	useCase     *biz.UseCase
	provider    biz.OIDCProvider
	settings    OIDCSettings
	now         func() time.Time
	random      io.Reader
	webLoginURL *url.URL
}

type oidcFlowCookie struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	IssuedAt int64  `json:"issued_at"`
}

func NewOIDCHTTP(useCase *biz.UseCase, provider biz.OIDCProvider, settings OIDCSettings) (*OIDCHTTP, error) {
	loginURL, err := url.Parse(settings.WebLoginURL)
	if useCase == nil || provider == nil || err != nil || loginURL.Host == "" || loginURL.User != nil ||
		loginURL.Path != "/login" || loginURL.RawQuery != "" || loginURL.Fragment != "" ||
		strings.TrimSpace(settings.ProviderName) == "" || len(settings.ProviderName) > 80 ||
		strings.TrimSpace(settings.Issuer) == "" || len(settings.VerificationKey) < 32 {
		return nil, errors.New("OIDC HTTP service is unavailable")
	}
	return &OIDCHTTP{
		useCase: useCase, provider: provider, settings: settings, now: time.Now, random: rand.Reader,
		webLoginURL: loginURL,
	}, nil
}

func (s *HTTP) oidcConfiguration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || len(r.URL.Query()) != 0 {
		if r.Method != http.MethodGet {
			httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		} else {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.oidc == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"enabled": true, "provider_name": s.oidc.settings.ProviderName,
		"start_url": "/api/v1/auth/oidc/start",
	})
}

func (s *OIDCHTTP) Start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if len(r.URL.Query()) != 0 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_request")
		return
	}
	state, err := randomOIDCValue(s.random)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	nonce, err := randomOIDCValue(s.random)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	verifier, err := randomOIDCValue(s.random)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	flow := oidcFlowCookie{State: state, Nonce: nonce, Verifier: verifier, IssuedAt: s.now().UTC().Unix()}
	encoded, err := s.encodeFlow(flow)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	destination, err := s.provider.AuthorizationURL(ctx, state, nonce, verifier)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	s.setFlowCookie(w, encoded, int(oidcFlowTTL/time.Second))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, destination, http.StatusFound)
}

func (s *OIDCHTTP) Callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	s.clearFlowCookie(w)
	w.Header().Set("Cache-Control", "no-store")
	flowCookie, err := r.Cookie(oidcFlowCookieName)
	if err != nil {
		s.redirectError(w, r, "invalid_flow")
		return
	}
	flow, err := s.decodeFlow(flowCookie.Value)
	if err != nil || !constantTimeString(flow.State, r.URL.Query().Get("state")) {
		s.redirectError(w, r, "invalid_flow")
		return
	}
	query := r.URL.Query()
	if providerError := query.Get("error"); providerError != "" {
		s.redirectError(w, r, "provider_rejected")
		return
	}
	if len(query) != 2 || len(query["state"]) != 1 || len(query["code"]) != 1 || query.Get("code") == "" {
		s.redirectError(w, r, "invalid_flow")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	claims, err := s.provider.Verify(ctx, query.Get("code"), flow.Verifier, flow.Nonce)
	if err != nil {
		s.redirectError(w, r, "verification_failed")
		return
	}
	exchange, err := s.useCase.PrepareOIDCLogin(ctx, claims.Issuer, claims.Subject, claims.Email,
		claims.EmailVerified, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		code := "unavailable"
		if errors.Is(err, biz.ErrOIDCAccountNotProvisioned) {
			code = "account_not_provisioned"
		} else if errors.Is(err, biz.ErrOIDCInvalid) || errors.Is(err, biz.ErrOIDCIdentityConflict) {
			code = "verification_failed"
		}
		s.redirectError(w, r, code)
		return
	}
	destination := *s.webLoginURL
	destination.Fragment = "oidc=" + exchange
	http.Redirect(w, r, destination.String(), http.StatusFound)
}

func (s *OIDCHTTP) Exchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	var request struct {
		Token string `json:"token"`
	}
	if !httpx.DecodeRequest(w, r, &request) {
		return
	}
	credentials, err := s.useCase.CompleteOIDCLogin(r.Context(), request.Token, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		if errors.Is(err, biz.ErrOIDCInvalid) {
			w.Header().Set("Cache-Control", "no-store")
			httpx.ErrorRequest(w, r, http.StatusUnauthorized, "invalid_oidc_exchange")
			return
		}
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "oidc_unavailable")
		return
	}
	writeCredentials(w, http.StatusOK, credentials)
}

func (s *OIDCHTTP) encodeFlow(flow oidcFlowCookie) (string, error) {
	payload, err := json.Marshal(flow)
	if err != nil || len(payload) > 1024 {
		return "", errors.New("invalid OIDC flow")
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.settings.VerificationKey)
	_, _ = mac.Write([]byte("owndock.identity.oidc.flow.v1"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *OIDCHTTP) decodeFlow(value string) (oidcFlowCookie, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || len(value) > 2048 {
		return oidcFlowCookie{}, errors.New("invalid OIDC flow")
	}
	mac := hmac.New(sha256.New, s.settings.VerificationKey)
	_, _ = mac.Write([]byte("owndock.identity.oidc.flow.v1"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(parts[0]))
	expected := mac.Sum(nil)
	actual, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(actual, expected) {
		return oidcFlowCookie{}, errors.New("invalid OIDC flow")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oidcFlowCookie{}, errors.New("invalid OIDC flow")
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var flow oidcFlowCookie
	if decoder.Decode(&flow) != nil || flow.State == "" || flow.Nonce == "" || flow.Verifier == "" {
		return oidcFlowCookie{}, errors.New("invalid OIDC flow")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return oidcFlowCookie{}, errors.New("invalid OIDC flow")
	}
	now := s.now().UTC()
	issuedAt := time.Unix(flow.IssuedAt, 0)
	if issuedAt.After(now.Add(time.Minute)) || now.Sub(issuedAt) > oidcFlowTTL {
		return oidcFlowCookie{}, errors.New("expired OIDC flow")
	}
	return flow, nil
}

func (s *OIDCHTTP) setFlowCookie(w http.ResponseWriter, value string, maximumAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookieName, Value: value, Path: "/api/v1/auth/oidc",
		MaxAge: maximumAge, HttpOnly: true, Secure: s.settings.SecureCookie, SameSite: http.SameSiteLaxMode,
	})
}

func (s *OIDCHTTP) clearFlowCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookieName, Value: "", Path: "/api/v1/auth/oidc",
		MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true,
		Secure: s.settings.SecureCookie, SameSite: http.SameSiteLaxMode,
	})
}

func (s *OIDCHTTP) redirectError(w http.ResponseWriter, r *http.Request, code string) {
	destination := *s.webLoginURL
	destination.Fragment = "oidc_error=" + code
	http.Redirect(w, r, destination.String(), http.StatusFound)
}

func randomOIDCValue(reader io.Reader) (string, error) {
	value := make([]byte, 32)
	if _, err := io.ReadFull(reader, value); err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(value)
	clear(value)
	return encoded, nil
}

func constantTimeString(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
