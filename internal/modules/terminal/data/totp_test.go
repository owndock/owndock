package data

import (
	"github.com/owndock/owndock/internal/shared/security"
	"testing"
)

func TestAdminOTPRequiresConfigurationAndReplayStore(t *testing.T) {
	p := security.Principal{OrganizationID: "org", UserID: "owner"}
	t.Setenv("OWNDOCK_ADMIN_TOTP_org_owner", "")
	if (AdminOTP{}).Consume(t.Context(), p, "123456") == nil {
		t.Fatal("accepted missing configuration")
	}
	t.Setenv("OWNDOCK_ADMIN_TOTP_org_owner", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	if (AdminOTP{}).Consume(t.Context(), p, "123456") == nil {
		t.Fatal("accepted missing replay store")
	}
}
