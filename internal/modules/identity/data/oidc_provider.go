package data

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/owndock/owndock/internal/modules/identity/biz"
	"golang.org/x/oauth2"
)

const maximumOIDCClientSecretBytes = 4096

type OIDCProvider struct {
	issuer           string
	clientID         string
	clientSecretFile string
	redirectURL      string
	client           *http.Client
	mu               sync.Mutex
	provider         *coreoidc.Provider
}

func NewOIDCProvider(issuer, clientID, clientSecretFile, redirectURL string) (*OIDCProvider, error) {
	parsedIssuer, issuerErr := url.Parse(issuer)
	parsedRedirect, redirectErr := url.Parse(redirectURL)
	if issuerErr != nil || parsedIssuer.Scheme != "https" || parsedIssuer.Host == "" || parsedIssuer.User != nil ||
		parsedIssuer.RawQuery != "" || parsedIssuer.Fragment != "" || parsedIssuer.String() != issuer ||
		redirectErr != nil || !validOIDCRedirectURL(parsedRedirect, redirectURL) ||
		(clientID == "" || clientID != strings.TrimSpace(clientID)) ||
		clientSecretFile == "" || clientSecretFile != strings.TrimSpace(clientSecretFile) {
		return nil, errors.New("OIDC provider configuration is invalid")
	}
	transport := &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, ResponseHeaderTimeout: 10 * time.Second,
	}
	return &OIDCProvider{
		issuer: issuer, clientID: clientID, clientSecretFile: clientSecretFile, redirectURL: redirectURL,
		client: &http.Client{Transport: transport, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (p *OIDCProvider) AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	if !validOIDCFlowValue(state) || !validOIDCFlowValue(nonce) || !validOIDCFlowValue(verifier) {
		return "", biz.ErrOIDCInvalid
	}
	provider, err := p.resolve(ctx)
	if err != nil {
		return "", err
	}
	configuration := p.oauthConfig(provider, "")
	return configuration.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(verifier),
	), nil
}

func (p *OIDCProvider) Verify(ctx context.Context, code, verifier, expectedNonce string) (biz.OIDCClaims, error) {
	if strings.TrimSpace(code) == "" || len(code) > 4096 || !validOIDCFlowValue(verifier) || !validOIDCFlowValue(expectedNonce) {
		return biz.OIDCClaims{}, biz.ErrOIDCInvalid
	}
	provider, err := p.resolve(ctx)
	if err != nil {
		return biz.OIDCClaims{}, err
	}
	clientSecret, err := readOIDCClientSecret(p.clientSecretFile)
	if err != nil {
		return biz.OIDCClaims{}, err
	}
	defer clear(clientSecret)
	requestContext, cancel := context.WithTimeout(coreoidc.ClientContext(ctx, p.client), 15*time.Second)
	defer cancel()
	configuration := p.oauthConfig(provider, string(clientSecret))
	token, err := configuration.Exchange(requestContext, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return biz.OIDCClaims{}, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" || len(rawIDToken) > 128*1024 {
		return biz.OIDCClaims{}, biz.ErrOIDCInvalid
	}
	idToken, err := provider.Verifier(&coreoidc.Config{ClientID: p.clientID}).Verify(requestContext, rawIDToken)
	if err != nil {
		return biz.OIDCClaims{}, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	var claims struct {
		Nonce         string `json:"nonce"`
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil || !constantTimeEqual(claims.Nonce, expectedNonce) ||
		claims.Subject == "" || len(claims.Subject) > 255 || claims.Email == "" || len(claims.Email) > 320 {
		return biz.OIDCClaims{}, biz.ErrOIDCInvalid
	}
	return biz.OIDCClaims{
		Issuer: idToken.Issuer, Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified,
	}, nil
}

func (p *OIDCProvider) resolve(ctx context.Context) (*coreoidc.Provider, error) {
	if p == nil || p.client == nil {
		return nil, errors.New("OIDC provider is unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return p.provider, nil
	}
	requestContext, cancel := context.WithTimeout(coreoidc.ClientContext(ctx, p.client), 15*time.Second)
	defer cancel()
	provider, err := coreoidc.NewProvider(requestContext, p.issuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	endpoint := provider.Endpoint()
	if !exactHTTPSURL(endpoint.AuthURL) || !exactHTTPSURL(endpoint.TokenURL) {
		return nil, errors.New("OIDC provider returned an insecure endpoint")
	}
	p.provider = provider
	return provider, nil
}

func (p *OIDCProvider) oauthConfig(provider *coreoidc.Provider, clientSecret string) oauth2.Config {
	return oauth2.Config{
		ClientID: p.clientID, ClientSecret: clientSecret, Endpoint: provider.Endpoint(), RedirectURL: p.redirectURL,
		Scopes: []string{coreoidc.ScopeOpenID, "email", "profile"},
	}
}

func readOIDCClientSecret(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open OIDC client secret: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 ||
		info.Size() < 1 || info.Size() > maximumOIDCClientSecretBytes {
		return nil, errors.New("OIDC client secret file is invalid")
	}
	value, err := io.ReadAll(io.LimitReader(file, maximumOIDCClientSecretBytes+1))
	if err != nil || len(value) == 0 || len(value) > maximumOIDCClientSecretBytes {
		return nil, errors.New("OIDC client secret is invalid")
	}
	value = []byte(strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"))
	if len(value) == 0 || strings.ContainsAny(string(value), "\r\n\x00") {
		clear(value)
		return nil, errors.New("OIDC client secret is invalid")
	}
	return value, nil
}

func validOIDCFlowValue(value string) bool {
	if len(value) < 32 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' && character != '.' && character != '~' {
			return false
		}
	}
	return true
}

func constantTimeEqual(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func exactHTTPSURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		parsed.Fragment == "" && parsed.String() == value
}

func validOIDCRedirectURL(value *url.URL, raw string) bool {
	if value == nil || value.Host == "" || value.User != nil || value.Path != "/api/v1/auth/oidc/callback" ||
		value.RawQuery != "" || value.Fragment != "" || value.String() != raw {
		return false
	}
	if value.Scheme == "https" {
		return true
	}
	host := value.Hostname()
	address := net.ParseIP(host)
	return value.Scheme == "http" && (host == "localhost" || address != nil && address.IsLoopback())
}

var _ biz.OIDCProvider = (*OIDCProvider)(nil)
