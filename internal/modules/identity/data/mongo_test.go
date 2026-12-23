package data

import (
	"reflect"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/identity/biz"
	"github.com/owndock/owndock/internal/shared/security"
)

func TestPasswordResetDocumentRoundTrip(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	want := biz.PasswordReset{
		ID: "reset-1", OrganizationID: "organization-1", UserID: "user-1",
		TokenHash: "token-hash", Status: biz.PasswordResetStatusActive, Version: 1,
		CreatedBy: "owner-1", CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}
	if got := passwordResetDocumentFromDomain(want).domain(); !reflect.DeepEqual(got, want) {
		t.Fatalf("password reset round trip = %+v, want %+v", got, want)
	}
}

func TestDisabledUserDocumentRoundTrip(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	want := biz.User{
		ID: "user-1", OrganizationID: "organization-1", Email: "member@example.com",
		EmailNormalized: "member@example.com", DisplayName: "Team Member", Locale: "zh-CN",
		PasswordHash: "encoded", Role: security.RoleViewer, CreatedAt: now,
		Disabled: true, DisabledBy: "owner-1", DisabledAt: now.Add(time.Minute),
	}
	if got := userDocumentFromDomain(want).domain(); !reflect.DeepEqual(got, want) {
		t.Fatalf("disabled user round trip = %+v, want %+v", got, want)
	}
}
