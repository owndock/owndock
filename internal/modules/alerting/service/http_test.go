package service

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type alertRepositoryStub struct {
	rules      map[string]biz.Rule
	incidents  map[string]biz.Incident
	windows    map[string]biz.MaintenanceWindow
	channels   map[string]biz.NotificationChannel
	deliveries []biz.NotificationDelivery
}

type assigneeResolverStub struct{ allowed bool }

type sloResolverStub struct{}

func (sloResolverStub) ResolveSLO(_ context.Context, organizationID, projectID, objectiveID string) (biz.SLODefinition, error) {
	if organizationID != "org-1" || projectID != "project-1" || objectiveID != "slo-1" {
		return biz.SLODefinition{}, biz.ErrNotFound
	}
	return biz.SLODefinition{ApplicationID: "app-1", EnvironmentID: "env-1", Window: 7 * 24 * time.Hour}, nil
}

func (r assigneeResolverStub) CanAssign(context.Context, string, string, string) (bool, error) {
	return r.allowed, nil
}

type channelVerifierStub struct {
	err   error
	calls int
}

func (v *channelVerifierStub) Verify(context.Context, biz.NotificationChannel) (string, error) {
	v.calls++
	return "verified-binding", v.err
}

func TestNewHTTPRejectsShortCursorSigningKey(t *testing.T) {
	if _, err := NewHTTP(nil, nil, nil, []byte("short")); err == nil {
		t.Fatal("NewHTTP() accepted a short cursor signing key")
	}
}

func (r *alertRepositoryStub) CreateRule(_ context.Context, item biz.Rule, _ sharedaudit.Event) (biz.Rule, error) {
	r.rules[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) SaveRule(_ context.Context, item biz.Rule, expected uint64, _ sharedaudit.Event) (biz.Rule, error) {
	if current, ok := r.rules[item.ID]; !ok || current.Version != expected {
		return biz.Rule{}, biz.ErrConflict
	}
	r.rules[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) ListRules(_ context.Context, organizationID, projectID string) ([]biz.Rule, error) {
	items := make([]biz.Rule, 0, len(r.rules))
	for _, item := range r.rules {
		if item.OrganizationID == organizationID && item.ProjectID == projectID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *alertRepositoryStub) GetRule(_ context.Context, organizationID, projectID, ruleID string) (biz.Rule, error) {
	item, ok := r.rules[ruleID]
	if !ok || item.OrganizationID != organizationID || item.ProjectID != projectID {
		return biz.Rule{}, biz.ErrNotFound
	}
	return item, nil
}

func (r *alertRepositoryStub) ListIncidents(_ context.Context, organizationID string, filter biz.IncidentFilter) ([]biz.Incident, error) {
	items := make([]biz.Incident, 0, len(r.incidents))
	for _, item := range r.incidents {
		if item.OrganizationID == organizationID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *alertRepositoryStub) GetIncident(_ context.Context, organizationID, incidentID string) (biz.Incident, error) {
	item, ok := r.incidents[incidentID]
	if !ok || item.OrganizationID != organizationID {
		return biz.Incident{}, biz.ErrNotFound
	}
	return item, nil
}

func (r *alertRepositoryStub) SaveIncident(_ context.Context, item biz.Incident, expected uint64, _ sharedaudit.Event) (biz.Incident, error) {
	if current, ok := r.incidents[item.ID]; !ok || current.Version != expected {
		return biz.Incident{}, biz.ErrConflict
	}
	r.incidents[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) ListEnabledRules(context.Context, int) ([]biz.Rule, error) {
	return nil, nil
}

func (r *alertRepositoryStub) GetActiveIncident(context.Context, string, string) (biz.Incident, error) {
	return biz.Incident{}, biz.ErrNotFound
}

func (r *alertRepositoryStub) CreateIncident(_ context.Context, item biz.Incident, _ sharedaudit.Event) (biz.Incident, error) {
	r.incidents[item.ID] = item
	return item, nil
}
func (r *alertRepositoryStub) TransitionIncident(_ context.Context, current biz.Incident, _ uint64, _ sharedaudit.Event,
	replacement biz.Incident, _ sharedaudit.Event) (biz.Incident, error) {
	r.incidents[current.ID] = current
	r.incidents[replacement.ID] = replacement
	return replacement, nil
}

func (r *alertRepositoryStub) CreateMaintenanceWindow(_ context.Context, item biz.MaintenanceWindow, _ sharedaudit.Event) (biz.MaintenanceWindow, error) {
	r.windows[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) SaveMaintenanceWindow(_ context.Context, item biz.MaintenanceWindow, expected uint64, _ sharedaudit.Event) (biz.MaintenanceWindow, error) {
	if current, ok := r.windows[item.ID]; !ok || current.Version != expected {
		return biz.MaintenanceWindow{}, biz.ErrConflict
	}
	r.windows[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) ListMaintenanceWindows(_ context.Context, organizationID, projectID string) ([]biz.MaintenanceWindow, error) {
	items := make([]biz.MaintenanceWindow, 0, len(r.windows))
	for _, item := range r.windows {
		if item.OrganizationID == organizationID && item.ProjectID == projectID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *alertRepositoryStub) GetMaintenanceWindow(_ context.Context, organizationID, projectID, windowID string) (biz.MaintenanceWindow, error) {
	item, ok := r.windows[windowID]
	if !ok || item.OrganizationID != organizationID || item.ProjectID != projectID {
		return biz.MaintenanceWindow{}, biz.ErrNotFound
	}
	return item, nil
}

func (r *alertRepositoryStub) ListActiveMaintenanceWindows(_ context.Context, now time.Time, limit int) ([]biz.MaintenanceWindow, error) {
	items := make([]biz.MaintenanceWindow, 0, limit)
	for _, item := range r.windows {
		if item.ActiveAt(now) {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *alertRepositoryStub) CreateChannel(_ context.Context, item biz.NotificationChannel, _ sharedaudit.Event) (biz.NotificationChannel, error) {
	r.channels[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) SaveChannel(_ context.Context, item biz.NotificationChannel, expected uint64, _ sharedaudit.Event) (biz.NotificationChannel, error) {
	if current, ok := r.channels[item.ID]; !ok || current.Version != expected {
		return biz.NotificationChannel{}, biz.ErrConflict
	}
	r.channels[item.ID] = item
	return item, nil
}

func (r *alertRepositoryStub) ListChannels(_ context.Context, organizationID, projectID string) ([]biz.NotificationChannel, error) {
	items := make([]biz.NotificationChannel, 0, len(r.channels))
	for _, item := range r.channels {
		if item.OrganizationID == organizationID && item.ProjectID == projectID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *alertRepositoryStub) GetChannel(_ context.Context, organizationID, projectID, channelID string) (biz.NotificationChannel, error) {
	item, ok := r.channels[channelID]
	if !ok || item.OrganizationID != organizationID || item.ProjectID != projectID {
		return biz.NotificationChannel{}, biz.ErrNotFound
	}
	return item, nil
}

func (r *alertRepositoryStub) ListDeliveries(_ context.Context, organizationID, incidentID string, limit int) ([]biz.NotificationDelivery, error) {
	items := make([]biz.NotificationDelivery, 0, limit)
	for _, item := range r.deliveries {
		if item.OrganizationID == organizationID && item.IncidentID == incidentID {
			items = append(items, item)
		}
	}
	return items, nil
}

func TestAlertCursorIsSignedAndBoundToFilters(t *testing.T) {
	handler := newHTTP(nil, nil, nil, []byte(strings.Repeat("k", 32)))
	filter := biz.IncidentFilter{Status: biz.IncidentOpen, Severity: biz.SeverityWarning, Limit: 50}
	before := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	value := handler.encodeCursor([]string{"project-2", "project-1"}, filter, before, "incident-1")

	decoded := filter
	if err := handler.applyCursor(value, []string{"project-1", "project-2"}, &decoded); err != nil ||
		!decoded.BeforeAt.Equal(before) || decoded.BeforeID != "incident-1" {
		t.Fatalf("decoded cursor = %+v, err = %v", decoded, err)
	}
	if err := handler.applyCursor(value+"AAAA", []string{"project-1", "project-2"}, &decoded); err == nil {
		t.Fatal("tampered cursor was accepted")
	}
	changed := filter
	changed.Severity = biz.SeverityCritical
	if err := handler.applyCursor(value, []string{"project-1", "project-2"}, &changed); err == nil {
		t.Fatal("cursor was accepted for different filters")
	}
}

func TestAlertRuleMutationUsesCurrentProjectRole(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleViewer)
	recorder := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-rules",
		`{"name":"High memory","enabled":true,"severity":"warning","metric":"memory_usage","comparator":"gte","threshold":100,"for":"5m"}`)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}

	handler = newAlertTestHTTP(t, security.RoleMaintainer)
	recorder = alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-rules",
		`{"name":"High memory","enabled":true,"severity":"warning","metric":"memory_usage","comparator":"gte","threshold":100,"for":"5m","no_data_state":"alerting"}`)
	if recorder.Code != http.StatusCreated || !strings.Contains(recorder.Body.String(), `"project_id":"project-1"`) ||
		!strings.Contains(recorder.Body.String(), `"no_data_state":"alerting"`) {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestMissingTelemetryEvidenceOmitsSyntheticObservedValue(t *testing.T) {
	response := incidentResponseFromDomain(biz.Incident{Evidence: biz.Evidence{
		Metric: biz.MetricCPUUsage, Threshold: 80, DataStatus: biz.EvidenceUnavailable,
	}})
	if response.Evidence.Observed != nil || response.Evidence.DataStatus != biz.EvidenceUnavailable {
		t.Fatalf("evidence response = %#v", response.Evidence)
	}
	normal := incidentResponseFromDomain(biz.Incident{Evidence: biz.Evidence{Metric: biz.MetricCPUUsage, Observed: 90, Threshold: 80}})
	if normal.Evidence.Observed == nil || *normal.Evidence.Observed != 90 || normal.Evidence.DataStatus != "" {
		t.Fatalf("normal evidence response = %#v", normal.Evidence)
	}
}

func TestAlertRuleCreatesMultiWindowSLOBurnRateCondition(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	recorder := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-rules",
		`{"name":"Fast budget burn","enabled":true,"severity":"critical","metric":"slo_burn_rate","comparator":"gte","threshold":14.4,"for":"1m","slo_id":"slo-1","short_window":"5m","long_window":"1h"}`)
	if recorder.Code != http.StatusCreated || !strings.Contains(recorder.Body.String(), `"slo_id":"slo-1"`) ||
		!strings.Contains(recorder.Body.String(), `"application_id":"app-1"`) || !strings.Contains(recorder.Body.String(), `"short_window":"5m"`) {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}

	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-rules",
		`{"name":"Unsafe budget burn","enabled":true,"severity":"critical","metric":"slo_burn_rate","comparator":"gte","threshold":14.4,"for":"1m","slo_id":"slo-1","short_window":"5m","long_window":"6h"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertMaintenanceWindowLifecycleIsScopedVersionedAndBounded(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-maintenance-windows",
		`{"name":"Checkout release","reason":"Planned rollout","enabled":true,"application_id":"app-1","environment_id":"env-1","starts_at":"2026-10-02T11:55:00Z","ends_at":"2026-10-02T13:00:00Z"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"status":"active"`) ||
		!strings.Contains(created.Body.String(), `"application_id":"app-1"`) || !strings.Contains(created.Body.String(), `"version":1`) {
		t.Fatalf("create response = %d %s", created.Code, created.Body.String())
	}
	listed := alertExchange(handler, http.MethodGet, "/api/v1/projects/project-1/alert-maintenance-windows", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "Checkout release") {
		t.Fatalf("list response = %d %s", listed.Code, listed.Body.String())
	}
	updated := alertExchange(handler, http.MethodPatch, "/api/v1/projects/project-1/alert-maintenance-windows/id-1",
		`{"name":"Checkout release","reason":"Rollout completed early","enabled":false,"application_id":"app-1","environment_id":"env-1","starts_at":"2026-10-02T11:55:00Z","ends_at":"2026-10-02T13:00:00Z","expected_version":1}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status":"disabled"`) ||
		!strings.Contains(updated.Body.String(), `"version":2`) {
		t.Fatalf("update response = %d %s", updated.Code, updated.Body.String())
	}
	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-maintenance-windows",
		`{"name":"Invalid","reason":"Environment without application","enabled":true,"environment_id":"env-1","starts_at":"2026-10-02T12:05:00Z","ends_at":"2026-10-02T13:00:00Z"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertActionRejectsStaleVersion(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	repository := &alertRepositoryStub{rules: map[string]biz.Rule{}, incidents: map[string]biz.Incident{
		"incident-1": {ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", RuleID: "rule-1",
			RuleName: "High memory", Severity: biz.SeverityWarning, Status: biz.IncidentOpen, Version: 2,
			OpenedAt: now, UpdatedAt: now, Evidence: biz.Evidence{CapturedAt: now, WindowFrom: now.Add(-time.Minute),
				WindowTo: now, Metric: biz.MetricMemoryUsage, Observed: 200, Threshold: 100}},
	}}
	handler := newHTTP(biz.NewUseCase(repository, func() (string, error) { return "id", nil }, func() time.Time { return now }),
		func(context.Context, security.Principal) ([]string, error) { return []string{"project-1"}, nil },
		func(context.Context, string, string, string) (security.Role, error) {
			return security.RoleDeveloper, nil
		},
		[]byte(strings.Repeat("k", 32)))
	recorder := alertExchange(handler, http.MethodPost, "/api/v1/alerts/incident-1:acknowledge", `{"expected_version":1}`)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestAlertAssignmentRequiresCurrentProjectMembership(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	newRepository := func() *alertRepositoryStub {
		return &alertRepositoryStub{rules: map[string]biz.Rule{}, incidents: map[string]biz.Incident{
			"incident-1": {ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", RuleID: "rule-1",
				RuleName: "High memory", Severity: biz.SeverityWarning, Status: biz.IncidentOpen, Version: 1,
				OpenedAt: now, UpdatedAt: now, Evidence: biz.Evidence{CapturedAt: now, WindowFrom: now.Add(-time.Minute),
					WindowTo: now, Metric: biz.MetricMemoryUsage, Observed: 200, Threshold: 100}},
		}}
	}
	newHandler := func(allowed bool) *HTTP {
		useCase := biz.NewUseCase(newRepository(), func() (string, error) { return "id", nil }, func() time.Time { return now }).
			WithAssigneeResolver(assigneeResolverStub{allowed: allowed})
		return newHTTP(useCase,
			func(context.Context, security.Principal) ([]string, error) { return []string{"project-1"}, nil },
			func(context.Context, string, string, string) (security.Role, error) {
				return security.RoleDeveloper, nil
			},
			[]byte(strings.Repeat("k", 32)))
	}
	rejected := alertExchange(newHandler(false), http.MethodPost, "/api/v1/alerts/incident-1:assign", `{"expected_version":1,"assignee_id":"outsider"}`)
	if rejected.Code != http.StatusUnprocessableEntity {
		t.Fatalf("outsider assignment response = %d %s", rejected.Code, rejected.Body.String())
	}
	accepted := alertExchange(newHandler(true), http.MethodPost, "/api/v1/alerts/incident-1:assign", `{"expected_version":1,"assignee_id":"member-1"}`)
	if accepted.Code != http.StatusOK || !strings.Contains(accepted.Body.String(), `"assignee_id":"member-1"`) {
		t.Fatalf("member assignment response = %d %s", accepted.Code, accepted.Body.String())
	}
}

func TestAlertNotificationChannelsHideSecretReferencesAndEnforceMaintainer(t *testing.T) {
	viewer := newAlertTestHTTP(t, security.RoleViewer)
	rejected := alertExchange(viewer, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary webhook","kind":"webhook","enabled":true,"events":["opened","recovered"],"endpoint_ref":"secret://primary-hook","signing_secret_ref":"secret://primary-signing"}`)
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("viewer response = %d %s", rejected.Code, rejected.Body.String())
	}

	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	unverifiedEnabled := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Unsafe webhook","kind":"webhook","enabled":true,"events":["opened"],"endpoint_ref":"secret://primary-hook"}`)
	if unverifiedEnabled.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unverified enabled response = %d %s", unverifiedEnabled.Code, unverifiedEnabled.Body.String())
	}
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary webhook","kind":"webhook","enabled":false,"events":["opened","recovered"],"endpoint_ref":"secret://primary-hook","signing_secret_ref":"secret://primary-signing"}`)
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "secret://") ||
		!strings.Contains(created.Body.String(), `"endpoint_configured":true`) ||
		!strings.Contains(created.Body.String(), `"signing_secret_configured":true`) ||
		!strings.Contains(created.Body.String(), `"verified":false`) {
		t.Fatalf("create response = %d %s", created.Code, created.Body.String())
	}
	listed := alertExchange(handler, http.MethodGet, "/api/v1/projects/project-1/alert-channels", "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "secret://") || !strings.Contains(listed.Body.String(), "Primary webhook") {
		t.Fatalf("list response = %d %s", listed.Code, listed.Body.String())
	}
	updated := alertExchange(handler, http.MethodPatch, "/api/v1/projects/project-1/alert-channels/id-1",
		`{"name":"Primary webhook","kind":"webhook","enabled":false,"events":["opened","recovered"],"clear_signing_secret":true,"expected_version":1}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"signing_secret_configured":false`) {
		t.Fatalf("update response = %d %s", updated.Code, updated.Body.String())
	}
}

func TestAlertNotificationSlackChannelRejectsUnusedSigningSecret(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary Slack","kind":"slack","enabled":false,"events":["opened","recovered"],"endpoint_ref":"secret://slack"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"kind":"slack"`) ||
		!strings.Contains(created.Body.String(), `"signing_secret_configured":false`) || strings.Contains(created.Body.String(), "secret://") {
		t.Fatalf("Slack create response = %d %s", created.Code, created.Body.String())
	}

	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Misleading Slack","kind":"slack","enabled":false,"events":["opened"],"endpoint_ref":"secret://slack","signing_secret_ref":"secret://unused"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Slack signing-secret response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertNotificationEmailChannelRejectsUnusedSigningSecret(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary email","kind":"email","enabled":false,"events":["opened","recovered"],"endpoint_ref":"secret://email"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"kind":"email"`) ||
		!strings.Contains(created.Body.String(), `"signing_secret_configured":false`) || strings.Contains(created.Body.String(), "secret://") {
		t.Fatalf("email create response = %d %s", created.Code, created.Body.String())
	}

	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Misleading email","kind":"email","enabled":false,"events":["opened"],"endpoint_ref":"secret://email","signing_secret_ref":"secret://unused"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("email signing-secret response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertNotificationPagerDutyChannelRejectsUnusedSigningSecret(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary on-call","kind":"pagerduty","enabled":false,"events":["opened","recovered"],"endpoint_ref":"secret://pagerduty"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"kind":"pagerduty"`) ||
		!strings.Contains(created.Body.String(), `"signing_secret_configured":false`) || strings.Contains(created.Body.String(), "secret://") {
		t.Fatalf("PagerDuty create response = %d %s", created.Code, created.Body.String())
	}

	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Misleading on-call","kind":"pagerduty","enabled":false,"events":["opened"],"endpoint_ref":"secret://pagerduty","signing_secret_ref":"secret://unused"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PagerDuty signing-secret response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertNotificationTeamsChannelRejectsUnusedSigningSecret(t *testing.T) {
	handler := newAlertTestHTTP(t, security.RoleMaintainer)
	created := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Primary Teams","kind":"teams","enabled":false,"events":["opened","recovered"],"endpoint_ref":"secret://teams"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"kind":"teams"`) ||
		!strings.Contains(created.Body.String(), `"signing_secret_configured":false`) || strings.Contains(created.Body.String(), "secret://") {
		t.Fatalf("Microsoft Teams create response = %d %s", created.Code, created.Body.String())
	}

	invalid := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels",
		`{"name":"Misleading Teams","kind":"teams","enabled":false,"events":["opened"],"endpoint_ref":"secret://teams","signing_secret_ref":"secret://unused"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Microsoft Teams signing-secret response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAlertNotificationChannelVerificationUsesVersionAndHidesChallenge(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	repository := &alertRepositoryStub{rules: map[string]biz.Rule{}, incidents: map[string]biz.Incident{}, channels: map[string]biz.NotificationChannel{
		"channel-1": {
			ID: "channel-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "Primary",
			Kind: biz.ChannelKindWebhook, Enabled: true, Events: []biz.NotificationEventKind{biz.NotificationEventOpened},
			EndpointRef: "secret://primary", Version: 1, CreatedBy: "user-1", UpdatedBy: "user-1",
			CreatedAt: now, UpdatedAt: now,
		},
	}}
	verifier := &channelVerifierStub{}
	sequence := 0
	newID := func() (string, error) { sequence++; return "id-" + strconv.Itoa(sequence), nil }
	handler := newHTTP(
		biz.NewUseCase(repository, newID, func() time.Time { return now }),
		func(context.Context, security.Principal) ([]string, error) { return []string{"project-1"}, nil },
		func(context.Context, string, string, string) (security.Role, error) {
			return security.RoleMaintainer, nil
		},
		[]byte(strings.Repeat("k", 32)),
	).WithNotifications(biz.NewNotificationUseCase(repository, newID, func() time.Time { return now }).WithVerifier(verifier))

	stale := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels/channel-1:verify", `{"expected_version":2}`)
	if stale.Code != http.StatusConflict || verifier.calls != 0 {
		t.Fatalf("stale response=%d calls=%d body=%s", stale.Code, verifier.calls, stale.Body.String())
	}
	verified := alertExchange(handler, http.MethodPost, "/api/v1/projects/project-1/alert-channels/channel-1:verify", `{"expected_version":1}`)
	if verified.Code != http.StatusOK || verifier.calls != 1 || !strings.Contains(verified.Body.String(), `"verified":true`) ||
		strings.Contains(verified.Body.String(), "secret://") || strings.Contains(verified.Body.String(), "challenge") {
		t.Fatalf("verify response=%d calls=%d body=%s", verified.Code, verifier.calls, verified.Body.String())
	}
}

func TestAlertResponsesIncludeReadableScopePresentation(t *testing.T) {
	presentation := biz.ScopePresentation{
		ApplicationName: "Payments API", EnvironmentName: "Production",
		ReleaseImageDigest: "registry.example.test/payments/api@sha256:" + strings.Repeat("a", 64),
		RuntimeTargetName:  "Primary target",
	}
	rule := ruleResponseFromDomain(biz.Rule{Presentation: presentation})
	incident := incidentResponseFromDomain(biz.Incident{Presentation: presentation})
	for name, values := range map[string][4]string{
		"rule":     {rule.ApplicationName, rule.EnvironmentName, rule.ReleaseImage, rule.RuntimeTargetName},
		"incident": {incident.ApplicationName, incident.EnvironmentName, incident.ReleaseImage, incident.RuntimeTargetName},
	} {
		if values != [4]string{"Payments API", "Production", presentation.ReleaseImageDigest, "Primary target"} {
			t.Fatalf("%s presentation = %#v", name, values)
		}
	}
}

func newAlertTestHTTP(t *testing.T, projectRole security.Role) *HTTP {
	t.Helper()
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	sequence := 0
	repository := &alertRepositoryStub{rules: map[string]biz.Rule{}, incidents: map[string]biz.Incident{}, windows: map[string]biz.MaintenanceWindow{}, channels: map[string]biz.NotificationChannel{}}
	newID := func() (string, error) { sequence++; return "id-" + strconv.Itoa(sequence), nil }
	return newHTTP(
		biz.NewUseCase(repository, newID, func() time.Time { return now }).WithSLOResolver(sloResolverStub{}).WithMaintenanceWindows(repository),
		func(context.Context, security.Principal) ([]string, error) { return []string{"project-1"}, nil },
		func(context.Context, string, string, string) (security.Role, error) { return projectRole, nil },
		[]byte(strings.Repeat("k", 32)),
	).WithNotifications(biz.NewNotificationUseCase(repository, newID, func() time.Time { return now }).WithVerifier(&channelVerifierStub{})).withClock(func() time.Time { return now })
}

func alertExchange(handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer,
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}
