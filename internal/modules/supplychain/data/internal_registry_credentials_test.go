package data

import (
	"context"
	"errors"
	"testing"

	"github.com/owndock/owndock/internal/modules/supplychain/biz"
	"github.com/owndock/owndock/internal/shared/registryauth"
)

type fallbackRegistryCredentialProvider struct {
	calls int
}

func (p *fallbackRegistryCredentialProvider) ResolveRegistryCredential(_ context.Context,
	_, _, _ string) (biz.RegistryCredential, error) {
	p.calls++
	return biz.RegistryCredential{AuthenticationMode: registryauth.ModeBasic, Username: "fallback", Password: []byte("secret")}, nil
}

func TestInternalRegistryCredentialProviderIssuesFreshProjectCredential(t *testing.T) {
	fallback := &fallbackRegistryCredentialProvider{}
	calls := 0
	provider := NewInternalRegistryCredentialProvider(fallback, "registry.example.com",
		func(_ context.Context, projectID string) (string, string, []byte, error) {
			calls++
			if projectID != "project-1" {
				t.Fatalf("projectID = %q", projectID)
			}
			return "registry.example.com", "service-user", []byte("one-time-secret"), nil
		})
	credential, err := provider.ResolveRegistryCredential(t.Context(), "project-1",
		registryauth.InternalCredentialID, "registry.example.com")
	if err != nil || credential.Username != "service-user" || string(credential.Password) != "one-time-secret" ||
		calls != 1 || fallback.calls != 0 {
		t.Fatalf("credential=%+v calls=%d fallback=%d err=%v", credential, calls, fallback.calls, err)
	}
	delegated, err := provider.ResolveRegistryCredential(t.Context(), "project-1", "external-1", "quay.io")
	if err != nil || delegated.Username != "fallback" || fallback.calls != 1 {
		t.Fatalf("delegated=%+v fallback=%d err=%v", delegated, fallback.calls, err)
	}
}

func TestInternalRegistryCredentialProviderRejectsRegistryMismatch(t *testing.T) {
	provider := NewInternalRegistryCredentialProvider(nil, "registry.example.com",
		func(context.Context, string) (string, string, []byte, error) {
			return "registry.example.com", "service-user", []byte("secret"), nil
		})
	_, err := provider.ResolveRegistryCredential(t.Context(), "project-1",
		registryauth.InternalCredentialID, "other.example.com")
	if !errors.Is(err, biz.ErrRegistryAuthentication) {
		t.Fatalf("error = %v", err)
	}
}
