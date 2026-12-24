package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/modules/deployment/data"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type formalReferences struct {
	validateErr error
}

func (formalReferences) ValidateProject(context.Context, string, string) error { return nil }
func (r formalReferences) Validate(context.Context, string, string, string, string, string) error {
	return r.validateErr
}
func (formalReferences) FenceProductResourceAdmission(
	context.Context, string, string, string,
) (bool, error) {
	return true, nil
}

type auditRecorder struct{}

type allowAdmission struct{}

func (allowAdmission) EvaluateAdmission(context.Context,
	biz.AdmissionRequest) (biz.AdmissionSnapshot, error) {
	return (biz.AdmissionSnapshot{EvaluatedAt: time.Unix(100, 0), EnvironmentStage: "development",
		Policies: []biz.AdmissionPolicySnapshot{}, Evidence: []biz.AdmissionEvidenceSnapshot{},
		Verifications: []biz.AdmissionVerificationSnapshot{}, Waivers: []biz.AdmissionWaiverSnapshot{},
		Violations: []biz.AdmissionViolation{}, Decision: biz.AdmissionNotConfigured}).Seal()
}

type denyAdmission struct{}

func (denyAdmission) EvaluateAdmission(context.Context,
	biz.AdmissionRequest) (biz.AdmissionSnapshot, error) {
	snapshot, err := (biz.AdmissionSnapshot{EvaluatedAt: time.Unix(100, 0), EnvironmentStage: "production",
		Policies: []biz.AdmissionPolicySnapshot{{ID: "policy-1", Version: 2, Scope: "project",
			Mode: "enforced", Requirements: biz.AdmissionRequirementsSnapshot{RequireSBOM: true,
				AllowedSignaturePolicyIDs: []string{}}}},
		Evidence: []biz.AdmissionEvidenceSnapshot{}, Verifications: []biz.AdmissionVerificationSnapshot{},
		Waivers: []biz.AdmissionWaiverSnapshot{}, Violations: []biz.AdmissionViolation{{
			PolicyID: "policy-1", Code: biz.AdmissionSBOMMissing}}, Decision: biz.AdmissionDenied}).Seal()
	if err != nil {
		return biz.AdmissionSnapshot{}, err
	}
	return snapshot, biz.AdmissionDeniedError{Snapshot: snapshot}
}

func (auditRecorder) Record(context.Context, sharedaudit.Event) error { return nil }

func developerPrincipal() security.Principal {
	return security.Principal{UserID: "u", OrganizationID: "o", SessionID: "s", Role: security.RoleDeveloper}
}

func formalRequest(method, body string, principal security.Principal) *http.Request {
	return authenticatedRequest(method, "/api/v1/projects/p1/deployments", body, principal)
}

func authenticatedRequest(method, path, body string, principal security.Principal) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if principal.Valid() {
		request = request.WithContext(security.WithPrincipal(request.Context(), principal))
	}
	return request
}

func newTestUseCase(t *testing.T) *biz.UseCase {
	t.Helper()
	sequence := 0
	return biz.NewUseCase(
		data.NewMemoryRepository(),
		func() (string, error) {
			sequence++
			return fmt.Sprintf("dep-%d", sequence), nil
		},
		func() time.Time { return time.Unix(0, 0) },
	).WithFormalReferences(formalReferences{}).
		WithFormalSecurity(transaction.Passthrough{}, auditRecorder{}).
		WithAdmissionEvaluator(allowAdmission{})
}

func TestFormalCreateReturnsImmutableReferences(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	recorder := httptest.NewRecorder()
	request := formalRequest(http.MethodPost, `{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`, developerPrincipal())
	request.Header.Set("Idempotency-Key", "request-1")
	service.HandleFormal(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("formal create response = %d %s", recorder.Code, recorder.Body.String())
	}
	for _, field := range []string{"release_id", "runtime_target_id", "admission", "evaluation_digest"} {
		if !strings.Contains(recorder.Body.String(), `"`+field+`"`) {
			t.Fatalf("response missing %s: %s", field, recorder.Body.String())
		}
	}
}

func TestResponseIncludesReadableReleaseReference(t *testing.T) {
	item := biz.Deployment{ID: "deployment-1", ProjectID: "project-1", ApplicationID: "application-1",
		EnvironmentID: "environment-1", RuntimeTargetID: "target-1", ReleaseID: "release-1",
		ReleaseImageDigest: "registry.example.test/team/api@sha256:" + strings.Repeat("a", 64),
		Operation:          biz.OperationDeploy, TriggerSource: biz.TriggerSourceManual, Status: biz.StatusSucceeded,
		CreatedAt: time.Unix(1, 0).UTC(), UpdatedAt: time.Unix(2, 0).UTC()}
	response := toResponse(item)
	if response.ReleaseImageDigest != item.ReleaseImageDigest {
		t.Fatalf("release image digest = %q", response.ReleaseImageDigest)
	}
}

func TestFormalCreateAcceptsIdempotencyHeader(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	recorder := httptest.NewRecorder()
	request := formalRequest(http.MethodPost, `{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`, developerPrincipal())
	request.Header.Set("Idempotency-Key", "header-key")
	service.HandleFormal(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestFormalCreateReturnsSafeAdmissionDenialDetails(t *testing.T) {
	service := NewHTTP(newTestUseCase(t).WithAdmissionEvaluator(denyAdmission{}))
	recorder := httptest.NewRecorder()
	request := formalRequest(http.MethodPost,
		`{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`,
		developerPrincipal())
	request.Header.Set("Idempotency-Key", "denied-key")
	service.HandleFormal(recorder, request)
	if recorder.Code != http.StatusPreconditionFailed ||
		!strings.Contains(recorder.Body.String(), `"code":"deployment_admission_denied"`) ||
		!strings.Contains(recorder.Body.String(), `"code":"sbom_missing"`) ||
		!strings.Contains(recorder.Body.String(), `"version":2`) ||
		strings.Contains(recorder.Body.String(), "secret") {
		t.Fatalf("admission denial = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestFormalCreateRequiresIdempotencyHeader(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	recorder := httptest.NewRecorder()
	request := formalRequest(http.MethodPost, `{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`, developerPrincipal())
	service.HandleFormal(recorder, request)
	if recorder.Code != http.StatusUnprocessableEntity || !strings.Contains(recorder.Body.String(), "invalid_deployment") {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestFormalCreateRejectsRuntimeTargetThatIsNotReady(t *testing.T) {
	useCase := newTestUseCase(t).
		WithFormalReferences(formalReferences{validateErr: biz.ErrRuntimeTargetNotReady})
	service := NewHTTP(useCase)
	recorder := httptest.NewRecorder()
	request := formalRequest(
		http.MethodPost,
		`{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`,
		developerPrincipal(),
	)
	request.Header.Set("Idempotency-Key", "request-1")
	service.HandleFormal(recorder, request)
	if recorder.Code != http.StatusConflict ||
		!strings.Contains(recorder.Body.String(), "runtime_target_not_ready") {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestFormalAuthorizedRequiresDeploymentPermission(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	unauthenticated := httptest.NewRecorder()
	service.HandleFormal(unauthenticated, formalRequest(http.MethodPost, `{}`, security.Principal{}))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", unauthenticated.Code)
	}
	viewer := httptest.NewRecorder()
	service.HandleFormal(viewer, formalRequest(http.MethodPost, `{}`, security.Principal{UserID: "u", OrganizationID: "o", SessionID: "s", Role: security.RoleViewer}))
	if viewer.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d", viewer.Code)
	}
}

func TestFormalListGetAndCancel(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	create := httptest.NewRecorder()
	createRequest := formalRequest(
		http.MethodPost,
		`{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`,
		developerPrincipal(),
	)
	createRequest.Header.Set("Idempotency-Key", "request-1")
	service.HandleFormal(create, createRequest)
	if create.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", create.Code, create.Body.String())
	}

	list := httptest.NewRecorder()
	service.HandleFormal(list, formalRequest(http.MethodGet, "", developerPrincipal()))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"id":"dep-1"`) {
		t.Fatalf("list = %d %s", list.Code, list.Body.String())
	}

	get := httptest.NewRecorder()
	service.HandleFormal(get, authenticatedRequest(
		http.MethodGet, "/api/v1/projects/p1/deployments/dep-1", "", developerPrincipal(),
	))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"status":"queued"`) {
		t.Fatalf("get = %d %s", get.Code, get.Body.String())
	}

	maintainer := security.Principal{
		UserID: "m", OrganizationID: "o", SessionID: "s", Role: security.RoleMaintainer,
	}
	cancel := httptest.NewRecorder()
	service.HandleFormal(cancel, authenticatedRequest(
		http.MethodPost, "/api/v1/projects/p1/deployments/dep-1/cancel", "", maintainer,
	))
	if cancel.Code != http.StatusAccepted || !strings.Contains(cancel.Body.String(), `"status":"canceling"`) {
		t.Fatalf("cancel = %d %s", cancel.Code, cancel.Body.String())
	}
}

func TestFormalRetryAndRollbackCreateLinkedOperations(t *testing.T) {
	repository := data.NewMemoryRepository()
	sequence := 0
	now := time.Unix(100, 0)
	useCase := biz.NewUseCase(repository, func() (string, error) {
		sequence++
		return fmt.Sprintf("derived-%d", sequence), nil
	}, func() time.Time { return now }).
		WithFormalReferences(formalReferences{}).
		WithFormalSecurity(transaction.Passthrough{}, auditRecorder{}).
		WithAdmissionEvaluator(allowAdmission{})
	service := NewHTTP(useCase)

	source, err := biz.NewFormal(
		"source", "p1", "release-new", "app-1", "env-1", "target-1", "source-key", now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Transition(biz.StatusPreparing, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := source.Fail(biz.FailureImagePull, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Create(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	previous, err := biz.NewFormal(
		"previous", "p1", "release-old", "app-1", "env-1", "target-1", "previous-key", now.Add(-time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := previous.Transition(biz.StatusPreparing, now.Add(-59*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := previous.Transition(biz.StatusDeploying, now.Add(-58*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := previous.Transition(biz.StatusCommitting, now.Add(-57*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := previous.Transition(biz.StatusSucceeded, now.Add(-56*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Create(t.Context(), previous); err != nil {
		t.Fatal(err)
	}

	getSource := httptest.NewRecorder()
	service.HandleFormal(getSource, authenticatedRequest(
		http.MethodGet, "/api/v1/projects/p1/deployments/source", "", developerPrincipal(),
	))
	if getSource.Code != http.StatusOK ||
		!strings.Contains(getSource.Body.String(), `"failure_category":"image_pull"`) {
		t.Fatalf("failed source = %d %s", getSource.Code, getSource.Body.String())
	}

	retry := httptest.NewRecorder()
	retryRequest := authenticatedRequest(
		http.MethodPost, "/api/v1/projects/p1/deployments/source/retry", "", developerPrincipal(),
	)
	retryRequest.Header.Set("Idempotency-Key", "retry-key")
	service.HandleFormal(retry, retryRequest)
	if retry.Code != http.StatusCreated ||
		!strings.Contains(retry.Body.String(), `"operation":"retry"`) ||
		!strings.Contains(retry.Body.String(), `"source_deployment_id":"source"`) {
		t.Fatalf("retry = %d %s", retry.Code, retry.Body.String())
	}

	maintainer := security.Principal{
		UserID: "m", OrganizationID: "o", SessionID: "s", Role: security.RoleMaintainer,
	}
	rollback := httptest.NewRecorder()
	rollbackRequest := authenticatedRequest(
		http.MethodPost,
		"/api/v1/projects/p1/deployments/source/rollback",
		`{"release_id":"release-old"}`,
		maintainer,
	)
	rollbackRequest.Header.Set("Content-Type", "application/json")
	rollbackRequest.Header.Set("Idempotency-Key", "rollback-key")
	service.HandleFormal(rollback, rollbackRequest)
	if rollback.Code != http.StatusCreated ||
		!strings.Contains(rollback.Body.String(), `"operation":"rollback"`) ||
		!strings.Contains(rollback.Body.String(), `"release_id":"release-old"`) ||
		!strings.Contains(rollback.Body.String(), `"source_deployment_id":"source"`) {
		t.Fatalf("rollback = %d %s", rollback.Code, rollback.Body.String())
	}
}

func TestFormalDerivedOperationsRejectInvalidSourceState(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	create := httptest.NewRecorder()
	createRequest := formalRequest(
		http.MethodPost,
		`{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1"}`,
		developerPrincipal(),
	)
	createRequest.Header.Set("Idempotency-Key", "create-key")
	service.HandleFormal(create, createRequest)
	if create.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", create.Code, create.Body.String())
	}

	retry := httptest.NewRecorder()
	retryRequest := authenticatedRequest(
		http.MethodPost, "/api/v1/projects/p1/deployments/dep-1/retry", "", developerPrincipal(),
	)
	retryRequest.Header.Set("Idempotency-Key", "retry-key")
	service.HandleFormal(retry, retryRequest)
	if retry.Code != http.StatusConflict || !strings.Contains(retry.Body.String(), "deployment_conflict") {
		t.Fatalf("retry = %d %s", retry.Code, retry.Body.String())
	}
}

func TestStrategyIsPartOfDeploymentIdentity(t *testing.T) {
	service := NewHTTP(newTestUseCase(t))
	for _, tc := range []struct {
		strategy string
		status   int
	}{
		{"invalid", http.StatusUnprocessableEntity}, {"canary", 201}, {"canary", 201}, {"blue_green", 409},
	} {
		req := formalRequest(http.MethodPost, fmt.Sprintf(`{"release_id":"rel-1","application_id":"app-1","environment_id":"env-1","runtime_target_id":"target-1","strategy":%q}`, tc.strategy), developerPrincipal())
		req.Header.Set("Idempotency-Key", "strategy-test")
		w := httptest.NewRecorder()
		service.HandleFormal(w, req)
		if w.Code != tc.status || w.Code == 201 && !strings.Contains(w.Body.String(), `"strategy":"canary"`) {
			t.Fatalf("%s: %d %s", tc.strategy, w.Code, w.Body.String())
		}
	}
}

func TestRollbackTriggerInResponse(t *testing.T) {
	for _, actor := range []string{"system:group-recovery", "system:rollout-monitor", "operator"} {
		item := biz.Deployment{Operation: biz.OperationRollback, RequestedBy: actor, TriggerSource: biz.TriggerSourceManual}
		if automatic := toResponse(item).TriggerSource == biz.TriggerSourceAutomatic; automatic != (actor != "operator") {
			t.Fatal(actor)
		}
	}
}
