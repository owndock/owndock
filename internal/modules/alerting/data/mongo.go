package data

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
	"github.com/owndock/owndock/internal/platform/mongotx"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoRepository struct {
	rules              *mongo.Collection
	incidents          *mongo.Collection
	maintenanceWindows *mongo.Collection
	applications       *mongo.Collection
	environments       *mongo.Collection
	releases           *mongo.Collection
	runtimeTargets     *mongo.Collection
	channels           *mongo.Collection
	events             *mongo.Collection
	deliveries         *mongo.Collection
	audits             *mongo.Collection
}

func NewMongoRepository(database *mongo.Database) *MongoRepository {
	return &MongoRepository{
		rules: database.Collection("alert_rules"), incidents: database.Collection("alert_incidents"),
		maintenanceWindows: database.Collection("alert_maintenance_windows"),
		applications:       database.Collection("product_applications"),
		environments:       database.Collection("environments"),
		releases:           database.Collection("releases"),
		runtimeTargets:     database.Collection("runtime_targets"),
		channels:           database.Collection("alert_notification_channels"),
		events:             database.Collection("alert_notification_events"),
		deliveries:         database.Collection("alert_notification_deliveries"),
		audits:             database.Collection("audit_events"),
	}
}

type maintenanceWindowDocument struct {
	ID             string        `bson:"_id"`
	OrganizationID string        `bson:"organization_id"`
	ProjectID      string        `bson:"project_id"`
	Name           string        `bson:"name"`
	Reason         string        `bson:"reason"`
	Enabled        bool          `bson:"enabled"`
	Scope          scopeDocument `bson:"scope"`
	StartsAt       time.Time     `bson:"starts_at"`
	EndsAt         time.Time     `bson:"ends_at"`
	ExpiresAt      time.Time     `bson:"expires_at"`
	Version        uint64        `bson:"version"`
	CreatedBy      string        `bson:"created_by"`
	UpdatedBy      string        `bson:"updated_by"`
	CreatedAt      time.Time     `bson:"created_at"`
	UpdatedAt      time.Time     `bson:"updated_at"`
}

func maintenanceWindowDocumentFromDomain(item biz.MaintenanceWindow) maintenanceWindowDocument {
	return maintenanceWindowDocument{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, Reason: item.Reason, Enabled: item.Enabled, Scope: scopeDocumentFromDomain(item.Scope),
		StartsAt: item.StartsAt.UTC(), EndsAt: item.EndsAt.UTC(), ExpiresAt: item.EndsAt.UTC().Add(90 * 24 * time.Hour),
		Version: item.Version, CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy,
		CreatedAt: item.CreatedAt.UTC(), UpdatedAt: item.UpdatedAt.UTC(),
	}
}

func (d maintenanceWindowDocument) domain() biz.MaintenanceWindow {
	return biz.MaintenanceWindow{
		ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		Name: d.Name, Reason: d.Reason, Enabled: d.Enabled, Scope: d.Scope.domain(),
		StartsAt: d.StartsAt, EndsAt: d.EndsAt, Version: d.Version,
		CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

type scopeDocument struct {
	ApplicationID   string `bson:"application_id,omitempty"`
	EnvironmentID   string `bson:"environment_id,omitempty"`
	ReleaseID       string `bson:"release_id,omitempty"`
	RuntimeTargetID string `bson:"runtime_target_id,omitempty"`
	InstanceID      string `bson:"instance_id,omitempty"`
}

func scopeDocumentFromDomain(value biz.Scope) scopeDocument {
	return scopeDocument{ApplicationID: value.ApplicationID, EnvironmentID: value.EnvironmentID,
		ReleaseID: value.ReleaseID, RuntimeTargetID: value.RuntimeTargetID, InstanceID: value.InstanceID}
}

func (d scopeDocument) domain() biz.Scope {
	return biz.Scope{ApplicationID: d.ApplicationID, EnvironmentID: d.EnvironmentID,
		ReleaseID: d.ReleaseID, RuntimeTargetID: d.RuntimeTargetID, InstanceID: d.InstanceID}
}

type namedScopeResourceDocument struct {
	ID        string `bson:"_id"`
	ProjectID string `bson:"project_id"`
	Name      string `bson:"name"`
}

type releaseScopeResourceDocument struct {
	ID            string `bson:"_id"`
	ProjectID     string `bson:"project_id"`
	ApplicationID string `bson:"application_id"`
	ImageDigest   string `bson:"image_digest"`
}

type scopePresentationSubject struct {
	ProjectID    string
	Scope        biz.Scope
	Presentation *biz.ScopePresentation
}

func (r *MongoRepository) enrichRuleScopePresentations(ctx context.Context, items []biz.Rule) error {
	subjects := make([]scopePresentationSubject, len(items))
	for index := range items {
		subjects[index] = scopePresentationSubject{ProjectID: items[index].ProjectID, Scope: items[index].Scope, Presentation: &items[index].Presentation}
	}
	return r.enrichScopePresentations(ctx, subjects)
}

func (r *MongoRepository) enrichIncidentScopePresentations(ctx context.Context, items []biz.Incident) error {
	subjects := make([]scopePresentationSubject, len(items))
	for index := range items {
		subjects[index] = scopePresentationSubject{ProjectID: items[index].ProjectID, Scope: items[index].Scope, Presentation: &items[index].Presentation}
	}
	return r.enrichScopePresentations(ctx, subjects)
}

func (r *MongoRepository) enrichScopePresentations(ctx context.Context, subjects []scopePresentationSubject) error {
	applicationIDs := scopeResourceIDs(subjects, func(scope biz.Scope) string { return scope.ApplicationID })
	environmentIDs := scopeResourceIDs(subjects, func(scope biz.Scope) string { return scope.EnvironmentID })
	releaseIDs := scopeResourceIDs(subjects, func(scope biz.Scope) string { return scope.ReleaseID })
	runtimeTargetIDs := scopeResourceIDs(subjects, func(scope biz.Scope) string { return scope.RuntimeTargetID })

	applications, err := loadNamedScopeResources(ctx, r.applications, applicationIDs, "applications")
	if err != nil {
		return err
	}
	environments, err := loadNamedScopeResources(ctx, r.environments, environmentIDs, "environments")
	if err != nil {
		return err
	}
	runtimeTargets, err := loadNamedScopeResources(ctx, r.runtimeTargets, runtimeTargetIDs, "runtime targets")
	if err != nil {
		return err
	}
	releases, err := loadReleaseScopeResources(ctx, r.releases, releaseIDs)
	if err != nil {
		return err
	}
	applyScopePresentations(subjects, applications, environments, releases, runtimeTargets)
	return nil
}

func scopeResourceIDs(subjects []scopePresentationSubject, selectID func(biz.Scope) string) []string {
	seen := make(map[string]struct{}, len(subjects))
	ids := make([]string, 0, len(subjects))
	for _, subject := range subjects {
		value := selectID(subject.Scope)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		ids = append(ids, value)
	}
	return ids
}

func loadNamedScopeResources(ctx context.Context, collection *mongo.Collection, ids []string, label string) (map[string]namedScopeResourceDocument, error) {
	resources := make(map[string]namedScopeResourceDocument, len(ids))
	if len(ids) == 0 {
		return resources, nil
	}
	cursor, err := collection.Find(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}},
		options.Find().SetProjection(bson.D{{Key: "_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "name", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("find alert scope %s: %w", label, err)
	}
	defer cursor.Close(ctx)
	var documents []namedScopeResourceDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert scope %s: %w", label, err)
	}
	for _, document := range documents {
		resources[document.ID] = document
	}
	return resources, nil
}

func loadReleaseScopeResources(ctx context.Context, collection *mongo.Collection, ids []string) (map[string]releaseScopeResourceDocument, error) {
	resources := make(map[string]releaseScopeResourceDocument, len(ids))
	if len(ids) == 0 {
		return resources, nil
	}
	cursor, err := collection.Find(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}},
		options.Find().SetProjection(bson.D{{Key: "_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "application_id", Value: 1}, {Key: "image_digest", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("find alert scope releases: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []releaseScopeResourceDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert scope releases: %w", err)
	}
	for _, document := range documents {
		resources[document.ID] = document
	}
	return resources, nil
}

func applyScopePresentations(subjects []scopePresentationSubject, applications, environments map[string]namedScopeResourceDocument,
	releases map[string]releaseScopeResourceDocument, runtimeTargets map[string]namedScopeResourceDocument) {
	for _, subject := range subjects {
		if subject.Presentation == nil {
			continue
		}
		if application, exists := applications[subject.Scope.ApplicationID]; exists && application.ProjectID == subject.ProjectID {
			subject.Presentation.ApplicationName = validScopeResourceName(application.Name)
		}
		if environment, exists := environments[subject.Scope.EnvironmentID]; exists && environment.ProjectID == subject.ProjectID {
			subject.Presentation.EnvironmentName = validScopeResourceName(environment.Name)
		}
		if target, exists := runtimeTargets[subject.Scope.RuntimeTargetID]; exists && target.ProjectID == subject.ProjectID {
			subject.Presentation.RuntimeTargetName = validScopeResourceName(target.Name)
		}
		if release, exists := releases[subject.Scope.ReleaseID]; exists && release.ProjectID == subject.ProjectID &&
			(subject.Scope.ApplicationID == "" || release.ApplicationID == subject.Scope.ApplicationID) {
			subject.Presentation.ReleaseImageDigest = validScopeReleaseImage(release.ImageDigest)
		}
	}
}

func validScopeResourceName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 200 {
		return ""
	}
	return value
}

func validScopeReleaseImage(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 {
		return ""
	}
	const marker = "@sha256:"
	index := strings.LastIndex(value, marker)
	if index <= 0 || len(value[index+len(marker):]) != 64 {
		return ""
	}
	for _, character := range value[index+len(marker):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return ""
		}
	}
	return value
}

type ruleDocument struct {
	ID                 string                        `bson:"_id"`
	OrganizationID     string                        `bson:"organization_id"`
	ProjectID          string                        `bson:"project_id"`
	Name               string                        `bson:"name"`
	NameNormalized     string                        `bson:"name_normalized"`
	Description        string                        `bson:"description,omitempty"`
	Enabled            bool                          `bson:"enabled"`
	Severity           biz.Severity                  `bson:"severity"`
	Metric             biz.Metric                    `bson:"metric"`
	Comparator         biz.Comparator                `bson:"comparator"`
	Threshold          float64                       `bson:"threshold"`
	ForDurationSeconds int64                         `bson:"for_duration_seconds"`
	NoDataState        biz.NoDataState               `bson:"no_data_state,omitempty"`
	Scope              scopeDocument                 `bson:"scope"`
	SLOBurnRate        *sloBurnRateConditionDocument `bson:"slo_burn_rate,omitempty"`
	RunbookURL         string                        `bson:"runbook_url,omitempty"`
	Version            uint64                        `bson:"version"`
	CreatedBy          string                        `bson:"created_by"`
	UpdatedBy          string                        `bson:"updated_by"`
	CreatedAt          time.Time                     `bson:"created_at"`
	UpdatedAt          time.Time                     `bson:"updated_at"`
}

type sloBurnRateConditionDocument struct {
	SLOID              string `bson:"slo_id"`
	ShortWindowSeconds int64  `bson:"short_window_seconds"`
	LongWindowSeconds  int64  `bson:"long_window_seconds"`
}

func sloBurnRateConditionDocumentFromDomain(value *biz.SLOBurnRateCondition) *sloBurnRateConditionDocument {
	if value == nil {
		return nil
	}
	return &sloBurnRateConditionDocument{SLOID: value.SLOID, ShortWindowSeconds: int64(value.ShortWindow.Seconds()), LongWindowSeconds: int64(value.LongWindow.Seconds())}
}

func (d *sloBurnRateConditionDocument) domain() *biz.SLOBurnRateCondition {
	if d == nil {
		return nil
	}
	return &biz.SLOBurnRateCondition{SLOID: d.SLOID, ShortWindow: time.Duration(d.ShortWindowSeconds) * time.Second, LongWindow: time.Duration(d.LongWindowSeconds) * time.Second}
}

func ruleDocumentFromDomain(item biz.Rule) ruleDocument {
	return ruleDocument{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, NameNormalized: strings.ToLower(item.Name), Description: item.Description,
		Enabled: item.Enabled, Severity: item.Severity, Metric: item.Metric,
		Comparator: item.Comparator, Threshold: item.Threshold, ForDurationSeconds: int64(item.ForDuration.Seconds()),
		NoDataState: item.NoDataState,
		Scope:       scopeDocumentFromDomain(item.Scope), SLOBurnRate: sloBurnRateConditionDocumentFromDomain(item.SLOBurnRate),
		RunbookURL: item.RunbookURL, Version: item.Version,
		CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
}

func (d ruleDocument) domain() biz.Rule {
	return biz.Rule{ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		Name: d.Name, Description: d.Description, Enabled: d.Enabled, Severity: d.Severity,
		Metric: d.Metric, Comparator: d.Comparator, Threshold: d.Threshold,
		ForDuration: time.Duration(d.ForDurationSeconds) * time.Second, NoDataState: biz.NormalizeNoDataState(d.NoDataState), Scope: d.Scope.domain(), SLOBurnRate: d.SLOBurnRate.domain(),
		RunbookURL: d.RunbookURL, Version: d.Version, CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy,
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

type evidencePointDocument struct {
	Timestamp time.Time `bson:"timestamp"`
	Value     float64   `bson:"value"`
}

type evidenceDocument struct {
	CapturedAt  time.Time                    `bson:"captured_at"`
	WindowFrom  time.Time                    `bson:"window_from"`
	WindowTo    time.Time                    `bson:"window_to"`
	Metric      biz.Metric                   `bson:"metric"`
	Observed    float64                      `bson:"observed"`
	Threshold   float64                      `bson:"threshold"`
	DataStatus  biz.EvidenceDataStatus       `bson:"data_status,omitempty"`
	Points      []evidencePointDocument      `bson:"points"`
	SLOBurnRate *sloBurnRateEvidenceDocument `bson:"slo_burn_rate,omitempty"`
}

type sloBurnRateEvidenceDocument struct {
	SLOID              string  `bson:"slo_id"`
	ShortWindowSeconds int64   `bson:"short_window_seconds"`
	LongWindowSeconds  int64   `bson:"long_window_seconds"`
	ShortBurnRate      float64 `bson:"short_burn_rate"`
	LongBurnRate       float64 `bson:"long_burn_rate"`
}

func sloBurnRateEvidenceDocumentFromDomain(value *biz.SLOBurnRateEvidence) *sloBurnRateEvidenceDocument {
	if value == nil {
		return nil
	}
	return &sloBurnRateEvidenceDocument{SLOID: value.SLOID, ShortWindowSeconds: int64(value.ShortWindow.Seconds()),
		LongWindowSeconds: int64(value.LongWindow.Seconds()), ShortBurnRate: value.ShortBurnRate, LongBurnRate: value.LongBurnRate}
}

func (d *sloBurnRateEvidenceDocument) domain() *biz.SLOBurnRateEvidence {
	if d == nil {
		return nil
	}
	return &biz.SLOBurnRateEvidence{SLOID: d.SLOID, ShortWindow: time.Duration(d.ShortWindowSeconds) * time.Second,
		LongWindow: time.Duration(d.LongWindowSeconds) * time.Second, ShortBurnRate: d.ShortBurnRate, LongBurnRate: d.LongBurnRate}
}

func evidenceDocumentFromDomain(value biz.Evidence) evidenceDocument {
	points := make([]evidencePointDocument, len(value.Points))
	for index, point := range value.Points {
		points[index] = evidencePointDocument{Timestamp: point.Timestamp, Value: point.Value}
	}
	return evidenceDocument{CapturedAt: value.CapturedAt, WindowFrom: value.WindowFrom,
		WindowTo: value.WindowTo, Metric: value.Metric, Observed: value.Observed,
		Threshold: value.Threshold, DataStatus: value.DataStatus, Points: points, SLOBurnRate: sloBurnRateEvidenceDocumentFromDomain(value.SLOBurnRate)}
}

func (d evidenceDocument) domain() biz.Evidence {
	points := make([]biz.EvidencePoint, len(d.Points))
	for index, point := range d.Points {
		points[index] = biz.EvidencePoint{Timestamp: point.Timestamp, Value: point.Value}
	}
	return biz.Evidence{CapturedAt: d.CapturedAt, WindowFrom: d.WindowFrom, WindowTo: d.WindowTo,
		Metric: d.Metric, Observed: d.Observed, Threshold: d.Threshold, DataStatus: d.DataStatus, Points: points, SLOBurnRate: d.SLOBurnRate.domain()}
}

type timelineDocument struct {
	ID        string    `bson:"id"`
	Action    string    `bson:"action"`
	ActorID   string    `bson:"actor_id"`
	Note      string    `bson:"note,omitempty"`
	CreatedAt time.Time `bson:"created_at"`
}

type incidentDocument struct {
	ID             string             `bson:"_id"`
	OrganizationID string             `bson:"organization_id"`
	ProjectID      string             `bson:"project_id"`
	RuleID         string             `bson:"rule_id"`
	RuleName       string             `bson:"rule_name"`
	Severity       biz.Severity       `bson:"severity"`
	Status         biz.IncidentStatus `bson:"status"`
	Scope          scopeDocument      `bson:"scope"`
	Evidence       evidenceDocument   `bson:"evidence"`
	AssigneeID     string             `bson:"assignee_id,omitempty"`
	SilencedUntil  *time.Time         `bson:"silenced_until,omitempty"`
	SilenceReason  string             `bson:"silence_reason,omitempty"`
	Version        uint64             `bson:"version"`
	OpenedAt       time.Time          `bson:"opened_at"`
	UpdatedAt      time.Time          `bson:"updated_at"`
	ResolvedAt     *time.Time         `bson:"resolved_at,omitempty"`
	Timeline       []timelineDocument `bson:"timeline"`
}

func incidentDocumentFromDomain(item biz.Incident) incidentDocument {
	timeline := make([]timelineDocument, len(item.Timeline))
	for index, entry := range item.Timeline {
		timeline[index] = timelineDocument{ID: entry.ID, Action: entry.Action, ActorID: entry.ActorID, Note: entry.Note, CreatedAt: entry.CreatedAt}
	}
	return incidentDocument{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		RuleID: item.RuleID, RuleName: item.RuleName, Severity: item.Severity, Status: item.Status,
		Scope: scopeDocumentFromDomain(item.Scope), Evidence: evidenceDocumentFromDomain(item.Evidence),
		AssigneeID: item.AssigneeID, SilencedUntil: item.SilencedUntil, SilenceReason: item.SilenceReason,
		Version: item.Version, OpenedAt: item.OpenedAt, UpdatedAt: item.UpdatedAt,
		ResolvedAt: item.ResolvedAt, Timeline: timeline}
}

func (d incidentDocument) domain() biz.Incident {
	timeline := make([]biz.TimelineEntry, len(d.Timeline))
	for index, entry := range d.Timeline {
		timeline[index] = biz.TimelineEntry{ID: entry.ID, Action: entry.Action, ActorID: entry.ActorID, Note: entry.Note, CreatedAt: entry.CreatedAt}
	}
	return biz.Incident{ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		RuleID: d.RuleID, RuleName: d.RuleName, Severity: d.Severity, Status: d.Status,
		Scope: d.Scope.domain(), Evidence: d.Evidence.domain(), AssigneeID: d.AssigneeID,
		SilencedUntil: d.SilencedUntil, SilenceReason: d.SilenceReason, Version: d.Version,
		OpenedAt: d.OpenedAt, UpdatedAt: d.UpdatedAt, ResolvedAt: d.ResolvedAt, Timeline: timeline}
}

func (r *MongoRepository) CreateRule(ctx context.Context, item biz.Rule, event sharedaudit.Event) (biz.Rule, error) {
	var created biz.Rule
	err := r.transaction(ctx, func(tx context.Context) error {
		count, err := r.rules.CountDocuments(tx, bson.D{{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID}})
		if err != nil {
			return fmt.Errorf("count alert rules: %w", err)
		}
		if count >= biz.MaximumRulesPerProject {
			return biz.ErrInvalidRule
		}
		if _, err := r.rules.InsertOne(tx, ruleDocumentFromDomain(item)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert alert rule: %w", err)
		}
		if err := r.insertAudit(tx, event); err != nil {
			return err
		}
		created = item
		return nil
	})
	return created, err
}

func (r *MongoRepository) SaveRule(ctx context.Context, item biz.Rule, expectedVersion uint64, event sharedaudit.Event) (biz.Rule, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		document := ruleDocumentFromDomain(item)
		result, err := r.rules.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID},
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "version", Value: expectedVersion}}, document)
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrConflict
		}
		if err != nil {
			return fmt.Errorf("save alert rule: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) ListRules(ctx context.Context, organizationID, projectID string) ([]biz.Rule, error) {
	cursor, err := r.rules.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(biz.MaximumRulesPerProject+1))
	if err != nil {
		return nil, fmt.Errorf("find alert rules: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []ruleDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert rules: %w", err)
	}
	if len(documents) > biz.MaximumRulesPerProject {
		return nil, biz.ErrInvalidRule
	}
	items := make([]biz.Rule, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	if err := r.enrichRuleScopePresentations(ctx, items); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *MongoRepository) GetRule(ctx context.Context, organizationID, projectID, ruleID string) (biz.Rule, error) {
	var document ruleDocument
	err := r.rules.FindOne(ctx, bson.D{{Key: "_id", Value: ruleID}, {Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Rule{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Rule{}, fmt.Errorf("find alert rule: %w", err)
	}
	items := []biz.Rule{document.domain()}
	if err := r.enrichRuleScopePresentations(ctx, items); err != nil {
		return biz.Rule{}, err
	}
	return items[0], nil
}

func (r *MongoRepository) CreateMaintenanceWindow(ctx context.Context, item biz.MaintenanceWindow, event sharedaudit.Event) (biz.MaintenanceWindow, error) {
	var created biz.MaintenanceWindow
	err := r.transaction(ctx, func(tx context.Context) error {
		count, err := r.maintenanceWindows.CountDocuments(tx, bson.D{
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "ends_at", Value: bson.D{{Key: "$gt", Value: item.CreatedAt.UTC()}}},
		})
		if err != nil {
			return fmt.Errorf("count alert maintenance windows: %w", err)
		}
		if count >= biz.MaximumMaintenanceWindowsPerProject {
			return biz.ErrInvalidMaintenanceWindow
		}
		if _, err := r.maintenanceWindows.InsertOne(tx, maintenanceWindowDocumentFromDomain(item)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert alert maintenance window: %w", err)
		}
		if err := r.insertAudit(tx, event); err != nil {
			return err
		}
		created = item
		return nil
	})
	return created, err
}

func (r *MongoRepository) SaveMaintenanceWindow(ctx context.Context, item biz.MaintenanceWindow, expectedVersion uint64, event sharedaudit.Event) (biz.MaintenanceWindow, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		result, err := r.maintenanceWindows.ReplaceOne(tx, bson.D{
			{Key: "_id", Value: item.ID}, {Key: "organization_id", Value: item.OrganizationID},
			{Key: "project_id", Value: item.ProjectID}, {Key: "version", Value: expectedVersion},
		}, maintenanceWindowDocumentFromDomain(item))
		if err != nil {
			return fmt.Errorf("save alert maintenance window: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) ListMaintenanceWindows(ctx context.Context, organizationID, projectID string) ([]biz.MaintenanceWindow, error) {
	cursor, err := r.maintenanceWindows.Find(ctx, bson.D{
		{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID},
	}, options.Find().SetSort(bson.D{{Key: "starts_at", Value: -1}, {Key: "_id", Value: -1}}).
		SetLimit(biz.MaximumMaintenanceWindowsPerProject))
	if err != nil {
		return nil, fmt.Errorf("find alert maintenance windows: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []maintenanceWindowDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert maintenance windows: %w", err)
	}
	items := make([]biz.MaintenanceWindow, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) GetMaintenanceWindow(ctx context.Context, organizationID, projectID, windowID string) (biz.MaintenanceWindow, error) {
	var document maintenanceWindowDocument
	err := r.maintenanceWindows.FindOne(ctx, bson.D{
		{Key: "_id", Value: windowID}, {Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID},
	}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.MaintenanceWindow{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.MaintenanceWindow{}, fmt.Errorf("find alert maintenance window: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) ListActiveMaintenanceWindows(ctx context.Context, now time.Time, limit int) ([]biz.MaintenanceWindow, error) {
	if limit < 1 || limit > biz.MaximumEvaluationMaintenanceWindows {
		return nil, biz.ErrInvalidMaintenanceWindow
	}
	cursor, err := r.maintenanceWindows.Find(ctx, bson.D{
		{Key: "enabled", Value: true}, {Key: "starts_at", Value: bson.D{{Key: "$lte", Value: now.UTC()}}},
		{Key: "ends_at", Value: bson.D{{Key: "$gt", Value: now.UTC()}}},
	}, options.Find().SetSort(bson.D{{Key: "ends_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(int64(limit+1)))
	if err != nil {
		return nil, fmt.Errorf("find active alert maintenance windows: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []maintenanceWindowDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode active alert maintenance windows: %w", err)
	}
	if len(documents) > limit {
		return nil, biz.ErrInvalidMaintenanceWindow
	}
	items := make([]biz.MaintenanceWindow, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) ListIncidents(ctx context.Context, organizationID string, filter biz.IncidentFilter) ([]biz.Incident, error) {
	query := bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: bson.D{{Key: "$in", Value: filter.ProjectIDs}}}}
	if filter.Status != "" {
		query = append(query, bson.E{Key: "status", Value: filter.Status})
	}
	if filter.Severity != "" {
		query = append(query, bson.E{Key: "severity", Value: filter.Severity})
	}
	if !filter.BeforeAt.IsZero() && filter.BeforeID != "" {
		query = append(query, bson.E{Key: "$or", Value: bson.A{
			bson.D{{Key: "updated_at", Value: bson.D{{Key: "$lt", Value: filter.BeforeAt}}}},
			bson.D{{Key: "updated_at", Value: filter.BeforeAt}, {Key: "_id", Value: bson.D{{Key: "$lt", Value: filter.BeforeID}}}},
		}})
	}
	cursor, err := r.incidents.Find(ctx, query, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(int64(filter.Limit+1)))
	if err != nil {
		return nil, fmt.Errorf("find alert incidents: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []incidentDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert incidents: %w", err)
	}
	items := make([]biz.Incident, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	if err := r.enrichIncidentScopePresentations(ctx, items); err != nil {
		return nil, err
	}
	return items, nil
}

func (r *MongoRepository) GetIncident(ctx context.Context, organizationID, incidentID string) (biz.Incident, error) {
	var document incidentDocument
	err := r.incidents.FindOne(ctx, bson.D{{Key: "_id", Value: incidentID}, {Key: "organization_id", Value: organizationID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Incident{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Incident{}, fmt.Errorf("find alert incident: %w", err)
	}
	items := []biz.Incident{document.domain()}
	if err := r.enrichIncidentScopePresentations(ctx, items); err != nil {
		return biz.Incident{}, err
	}
	return items[0], nil
}

func (r *MongoRepository) SaveIncident(ctx context.Context, item biz.Incident, expectedVersion uint64, event sharedaudit.Event) (biz.Incident, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		result, err := r.incidents.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID},
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "version", Value: expectedVersion}}, incidentDocumentFromDomain(item))
		if err != nil {
			return fmt.Errorf("save alert incident: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		if err := r.insertAudit(tx, event); err != nil {
			return err
		}
		return r.enqueueNotification(tx, item, event)
	})
	return item, err
}

func (r *MongoRepository) ListEnabledRules(ctx context.Context, limit int) ([]biz.Rule, error) {
	if limit < 1 || limit > biz.MaximumEvaluationRules {
		return nil, biz.ErrInvalidRule
	}
	cursor, err := r.rules.Find(ctx, bson.D{{Key: "enabled", Value: true}},
		options.Find().SetSort(bson.D{{Key: "updated_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("find enabled alert rules: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []ruleDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode enabled alert rules: %w", err)
	}
	items := make([]biz.Rule, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) GetActiveIncident(ctx context.Context, organizationID, ruleID string) (biz.Incident, error) {
	var document incidentDocument
	err := r.incidents.FindOne(ctx, bson.D{{Key: "organization_id", Value: organizationID},
		{Key: "rule_id", Value: ruleID}, {Key: "status", Value: bson.D{{Key: "$ne", Value: biz.IncidentResolved}}}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Incident{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Incident{}, fmt.Errorf("find active alert incident: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) CreateIncident(ctx context.Context, item biz.Incident, event sharedaudit.Event) (biz.Incident, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		if _, err := r.incidents.InsertOne(tx, incidentDocumentFromDomain(item)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert alert incident: %w", err)
		}
		if err := r.insertAudit(tx, event); err != nil {
			return err
		}
		return r.enqueueNotification(tx, item, event)
	})
	return item, err
}

// TransitionIncident atomically closes an incident whose telemetry was missing
// and opens the concrete threshold incident discovered when data returns. Keeping
// both writes and both notification outbox records in one transaction prevents a
// replica hand-off from leaving the rule with no active incident between causes.
func (r *MongoRepository) TransitionIncident(ctx context.Context, current biz.Incident, expectedVersion uint64,
	recoveredEvent sharedaudit.Event, replacement biz.Incident, openedEvent sharedaudit.Event) (biz.Incident, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		result, err := r.incidents.ReplaceOne(tx, bson.D{{Key: "_id", Value: current.ID},
			{Key: "organization_id", Value: current.OrganizationID}, {Key: "project_id", Value: current.ProjectID},
			{Key: "version", Value: expectedVersion}}, incidentDocumentFromDomain(current))
		if err != nil {
			return fmt.Errorf("close previous alert incident: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		if _, err := r.incidents.InsertOne(tx, incidentDocumentFromDomain(replacement)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert replacement alert incident: %w", err)
		}
		if err := r.insertAudit(tx, recoveredEvent); err != nil {
			return err
		}
		if err := r.insertAudit(tx, openedEvent); err != nil {
			return err
		}
		if err := r.enqueueNotification(tx, current, recoveredEvent); err != nil {
			return err
		}
		return r.enqueueNotification(tx, replacement, openedEvent)
	})
	return replacement, err
}

func (r *MongoRepository) enqueueNotification(ctx context.Context, incident biz.Incident, event sharedaudit.Event) error {
	var kind biz.NotificationEventKind
	switch event.Action {
	case "alert_incident.opened":
		kind = biz.NotificationEventOpened
	case "alert_incident.recovered":
		kind = biz.NotificationEventRecovered
	default:
		return nil
	}
	_, err := r.events.InsertOne(ctx, notificationEventDocument{
		ID: event.ID, OrganizationID: incident.OrganizationID, ProjectID: incident.ProjectID,
		IncidentID: incident.ID, Event: kind, Status: notificationEventPending,
		NextAttemptAt: event.CreatedAt.UTC(), CreatedAt: event.CreatedAt.UTC(), UpdatedAt: event.CreatedAt.UTC(),
		ExpiresAt: event.CreatedAt.UTC().Add(90 * 24 * time.Hour),
	})
	if err != nil {
		return fmt.Errorf("enqueue alert notification event: %w", err)
	}
	return nil
}

func (r *MongoRepository) transaction(ctx context.Context, operation func(context.Context) error) error {
	if mongo.SessionFromContext(ctx) != nil {
		return operation(ctx)
	}
	session, err := r.rules.Database().Client().StartSession()
	if err != nil {
		return fmt.Errorf("start alert transaction: %w", err)
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) { return nil, operation(tx) }, mongotx.Options())
	return err
}

func (r *MongoRepository) insertAudit(ctx context.Context, event sharedaudit.Event) error {
	_, err := r.audits.InsertOne(ctx, bson.D{
		{Key: "_id", Value: event.ID}, {Key: "organization_id", Value: event.OrganizationID},
		{Key: "project_id", Value: event.ProjectID}, {Key: "actor_id", Value: event.ActorID},
		{Key: "action", Value: event.Action}, {Key: "resource_type", Value: event.ResourceType},
		{Key: "resource_id", Value: event.ResourceID}, {Key: "request_id", Value: event.RequestID},
		{Key: "created_at", Value: event.CreatedAt.UTC()},
	})
	if err != nil {
		return fmt.Errorf("insert alert audit event: %w", err)
	}
	return nil
}
