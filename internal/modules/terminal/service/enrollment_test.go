package service

import (
	"context"
	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/platform/ingress"
	"github.com/owndock/owndock/internal/shared/security"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

type enrollmentService struct {
	biz.AdminAccess
	biz.AdminOTP
}

func (enrollmentService) Manage(context.Context, security.Principal, biz.Enrollment) (biz.EnrollmentResult, error) {
	return biz.EnrollmentResult{Bound: true}, nil
}
func TestEnrollmentBoundary(t *testing.T) {
	a := enrollmentService{}
	s := NewHTTP((&biz.UseCase{}).WithAdminAccess(a, nil, a))
	p := security.Principal{UserID: "u", SessionID: "s", OrganizationID: "o", Role: security.RoleOwner}
	const auth = "/api/v1/terminal-totp"
	const host = "/api/v1/managed-hosts/host/terminal-sessions"
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", auth, "", 405}, {"POST", auth, "{", 400}, {"POST", auth, `{"action":"status"}`, 200}, {"POST", host, `{"mode":"other"}`, 422}, {"POST", host, "{", 400},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		ctx := ingress.WithResolvedClientIP(security.WithPrincipal(r.Context(), p), netip.MustParseAddr("127.0.0.1"))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r.WithContext(ctx))
		if w.Code != tc.status || tc.status == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc.path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	writeError(w, httptest.NewRequest("POST", auth, nil), biz.ErrVerification)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
