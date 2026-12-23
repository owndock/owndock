package data

import (
	"context"
	"strings"

	"github.com/owndock/owndock/internal/modules/supplychain/biz"
	"github.com/owndock/owndock/internal/shared/registryauth"
)

type ProjectPullCredentialIssuer func(context.Context, string) (server, username string, password []byte, err error)

// InternalRegistryCredentialProvider resolves the reserved first-party
// credential to a fresh, short-lived Project pull grant. All other credential
// IDs are delegated to the ordinary Secret-backed provider.
type InternalRegistryCredentialProvider struct {
	fallback biz.RegistryCredentialProvider
	server   string
	issue    ProjectPullCredentialIssuer
}

func NewInternalRegistryCredentialProvider(fallback biz.RegistryCredentialProvider, server string,
	issue ProjectPullCredentialIssuer) *InternalRegistryCredentialProvider {
	return &InternalRegistryCredentialProvider{
		fallback: fallback, server: strings.ToLower(strings.TrimSpace(server)), issue: issue,
	}
}

func (p *InternalRegistryCredentialProvider) ResolveRegistryCredential(ctx context.Context,
	projectID, credentialID, registry string) (biz.RegistryCredential, error) {
	if credentialID != registryauth.InternalCredentialID {
		if p == nil || p.fallback == nil {
			return biz.RegistryCredential{}, biz.ErrRegistryAuthentication
		}
		return p.fallback.ResolveRegistryCredential(ctx, projectID, credentialID, registry)
	}
	if p == nil || p.issue == nil || strings.ToLower(strings.TrimSpace(registry)) != p.server {
		return biz.RegistryCredential{}, biz.ErrRegistryAuthentication
	}
	server, username, password, err := p.issue(ctx, strings.TrimSpace(projectID))
	if err != nil || strings.ToLower(strings.TrimSpace(server)) != p.server || username == "" || len(password) == 0 {
		clear(password)
		return biz.RegistryCredential{}, biz.ErrRegistryAuthentication
	}
	return biz.RegistryCredential{
		AuthenticationMode: registryauth.ModeBasic, Username: username, Password: password,
	}, nil
}

var _ biz.RegistryCredentialProvider = (*InternalRegistryCredentialProvider)(nil)
