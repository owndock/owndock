package data

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"strings"

	"github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const maximumOverviewProjects = 50

type MongoViewRepository struct {
	current  *mongo.Collection
	projects *mongo.Collection
	hosts    *mongo.Collection
	targets  *mongo.Collection
}

func NewMongoViewRepository(database *mongo.Database) *MongoViewRepository {
	return &MongoViewRepository{
		current:  database.Collection("runtime_inventory_current"),
		projects: database.Collection("projects"),
		hosts:    database.Collection("managed_hosts"),
		targets:  database.Collection("runtime_targets"),
	}
}

func (r *MongoViewRepository) ListProject(
	ctx context.Context,
	organizationID, projectID string,
	query biz.ViewQuery,
) (biz.StatePage, error) {
	if err := query.Validate(); err != nil {
		return biz.StatePage{}, err
	}
	if query.Cursor != "" {
		if _, err := decodeViewCursor(query.Cursor); err != nil {
			return biz.StatePage{}, err
		}
	}
	if err := scopeExists(ctx, r.projects, organizationID, projectID); err != nil {
		return biz.StatePage{}, err
	}
	if query.Kind == biz.KindNetwork || query.Kind == biz.KindVolume {
		if query.RuntimeTargetID == "" {
			return biz.StatePage{}, biz.ErrInvalidViewQuery
		}
		var target runtimeTargetNameDocument
		err := r.targets.FindOne(ctx, bson.M{"project_id": projectID, "_id": query.RuntimeTargetID}).Decode(&target)
		if err == mongo.ErrNoDocuments || err == nil && target.ManagedHostID == "" {
			return biz.StatePage{}, biz.ErrNotFound
		}
		if err != nil {
			return biz.StatePage{}, err
		}
		prefix := runtimeidentity.ResourceName(organizationID, projectID, target.ManagedHostID, query.RuntimeTargetID, "")
		return r.list(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "managed_host_id", Value: target.ManagedHostID}, {Key: "name", Value: bson.M{"$regex": "^" + prefix + "[a-z][a-z0-9-]{0,39}$"}}}, query)
	}
	if query.Kind != "" && query.Kind != biz.KindContainer {
		return biz.StatePage{Items: []biz.State{}}, nil
	}
	filter := bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "project_id", Value: projectID},
		{Key: "managed", Value: true},
		// Default requests only include verified containers.
		{Key: "kind", Value: biz.KindContainer},
	}
	summaryFilter := append(bson.D{}, filter...)
	if !query.IncludeAbsent {
		summaryFilter = append(summaryFilter, bson.E{Key: "presence", Value: biz.PresencePresent})
	}
	if query.RuntimeTargetID != "" {
		summaryFilter = append(summaryFilter, bson.E{Key: "runtime_target_id", Value: query.RuntimeTargetID})
	}
	summary, err := r.containerSummary(ctx, summaryFilter)
	if err != nil {
		return biz.StatePage{}, err
	}
	page, err := r.list(ctx, filter, query)
	if err != nil {
		return biz.StatePage{}, err
	}
	page.Summary = &summary
	return page, nil
}

func (r *MongoViewRepository) ListHost(
	ctx context.Context,
	organizationID, hostID string,
	query biz.ViewQuery,
) (biz.StatePage, error) {
	if err := query.Validate(); err != nil {
		return biz.StatePage{}, err
	}
	if query.Cursor != "" {
		if _, err := decodeViewCursor(query.Cursor); err != nil {
			return biz.StatePage{}, err
		}
	}
	if err := scopeExists(ctx, r.hosts, organizationID, hostID); err != nil {
		return biz.StatePage{}, err
	}
	return r.list(ctx, bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "managed_host_id", Value: hostID},
	}, query)
}

// SummarizeProjects returns the current, present managed-container health for
// an already-authorized bounded Project set. The caller owns Project access
// resolution; this repository still fences every row by Organization.
func (r *MongoViewRepository) SummarizeProjects(
	ctx context.Context,
	organizationID string,
	projectIDs []string,
) (biz.ContainerHealthSummary, error) {
	if strings.TrimSpace(organizationID) == "" || strings.TrimSpace(organizationID) != organizationID || len(projectIDs) > maximumOverviewProjects {
		return biz.ContainerHealthSummary{}, biz.ErrInvalidViewQuery
	}
	if len(projectIDs) == 0 {
		return biz.ContainerHealthSummary{}, nil
	}
	unique := make(bson.A, 0, len(projectIDs))
	seen := make(map[string]struct{}, len(projectIDs))
	for _, projectID := range projectIDs {
		if strings.TrimSpace(projectID) == "" || strings.TrimSpace(projectID) != projectID {
			return biz.ContainerHealthSummary{}, biz.ErrInvalidViewQuery
		}
		if _, exists := seen[projectID]; exists {
			continue
		}
		seen[projectID] = struct{}{}
		unique = append(unique, projectID)
	}
	return r.containerSummary(ctx, bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: unique}}},
		{Key: "managed", Value: true},
		{Key: "kind", Value: biz.KindContainer},
		{Key: "presence", Value: biz.PresencePresent},
	})
}

func scopeExists(
	ctx context.Context,
	collection *mongo.Collection,
	organizationID, id string,
) error {
	err := collection.FindOne(ctx, bson.D{
		{Key: "_id", Value: id},
		{Key: "organization_id", Value: organizationID},
	}, options.FindOne().SetProjection(bson.D{{Key: "_id", Value: 1}})).Err()
	if err == mongo.ErrNoDocuments {
		return biz.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("find runtime inventory scope: %w", err)
	}
	return nil
}

type viewCursor struct {
	Version         int      `json:"v"`
	RuntimeTargetID string   `json:"runtime_target_id"`
	Kind            biz.Kind `json:"kind"`
	Name            string   `json:"name"`
	RuntimeID       string   `json:"runtime_id"`
}

func (r *MongoViewRepository) list(
	ctx context.Context,
	filter bson.D,
	query biz.ViewQuery,
) (biz.StatePage, error) {
	if err := query.Validate(); err != nil {
		return biz.StatePage{}, err
	}
	if !query.IncludeAbsent {
		filter = append(filter, bson.E{Key: "presence", Value: biz.PresencePresent})
	}
	if query.RuntimeTargetID != "" {
		filter = append(filter, bson.E{Key: "runtime_target_id", Value: query.RuntimeTargetID})
	}
	if query.Kind != "" {
		filter = append(filter, bson.E{Key: "kind", Value: query.Kind})
	}
	if query.State != "" {
		filter = append(filter, bson.E{Key: "container.state", Value: query.State})
	}
	if query.Health != "" {
		if query.Health == "none" {
			filter = append(filter, bson.E{Key: "$expr", Value: bson.D{{
				Key: "$eq", Value: bson.A{
					bson.D{{Key: "$ifNull", Value: bson.A{"$container.health", ""}}},
					"",
				},
			}}})
		} else {
			filter = append(filter, bson.E{Key: "container.health", Value: query.Health})
		}
	}
	if query.Cursor != "" {
		cursor, err := decodeViewCursor(query.Cursor)
		if err != nil {
			return biz.StatePage{}, err
		}
		filter = append(filter, bson.E{Key: "$or", Value: cursorAfter(cursor)})
	}
	findCursor, err := r.current.Find(ctx, filter, options.Find().
		SetProjection(bson.D{
			{Key: "labels", Value: 0},
			{Key: "attributes", Value: 0},
			{Key: "expires_at", Value: 0},
		}).
		SetSort(viewSort()).SetLimit(int64(query.Limit+1)))
	if err != nil {
		return biz.StatePage{}, fmt.Errorf("find runtime inventory view: %w", err)
	}
	defer func() { _ = findCursor.Close(ctx) }()
	var documents []resourceDocument
	if err := findCursor.All(ctx, &documents); err != nil {
		return biz.StatePage{}, fmt.Errorf("decode runtime inventory view: %w", err)
	}
	page := biz.StatePage{Items: make([]biz.State, 0, min(len(documents), query.Limit))}
	for index, document := range documents {
		if index == query.Limit {
			last := documents[index-1]
			page.NextCursor, err = encodeViewCursor(viewCursor{
				Version: 1, RuntimeTargetID: last.RuntimeTargetID,
				Kind: last.Kind, Name: last.Name, RuntimeID: last.RuntimeID,
			})
			if err != nil {
				return biz.StatePage{}, err
			}
			break
		}
		state := document.state()
		if err := state.Validate(); err != nil {
			return biz.StatePage{}, fmt.Errorf("validate runtime inventory view: %w", err)
		}
		page.Items = append(page.Items, state)
	}
	if err := r.enrichRuntimeTargetNames(ctx, page.Items); err != nil {
		return biz.StatePage{}, err
	}
	return page, nil
}

type runtimeTargetNameDocument struct {
	ID            string `bson:"_id"`
	ProjectID     string `bson:"project_id"`
	ManagedHostID string `bson:"managed_host_id"`
	Name          string `bson:"name"`
}

func (r *MongoViewRepository) enrichRuntimeTargetNames(
	ctx context.Context,
	states []biz.State,
) error {
	if len(states) == 0 {
		return nil
	}
	ids := make(bson.A, 0, len(states))
	seen := make(map[string]struct{}, len(states))
	for _, state := range states {
		if _, exists := seen[state.RuntimeTargetID]; exists {
			continue
		}
		seen[state.RuntimeTargetID] = struct{}{}
		ids = append(ids, state.RuntimeTargetID)
	}
	cursor, err := r.targets.Find(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}}, options.Find().SetProjection(bson.D{
		{Key: "_id", Value: 1},
		{Key: "project_id", Value: 1},
		{Key: "managed_host_id", Value: 1},
		{Key: "name", Value: 1},
	}))
	if err != nil {
		return fmt.Errorf("find runtime target names: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []runtimeTargetNameDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return fmt.Errorf("decode runtime target names: %w", err)
	}
	byID := make(map[string]runtimeTargetNameDocument, len(documents))
	for _, document := range documents {
		if document.Name == "" || strings.TrimSpace(document.Name) != document.Name || len([]rune(document.Name)) > 80 {
			continue
		}
		byID[document.ID] = document
	}
	for index := range states {
		document, exists := byID[states[index].RuntimeTargetID]
		if !exists || document.ManagedHostID != states[index].ManagedHostID ||
			(states[index].ProjectID != "" && document.ProjectID != states[index].ProjectID) {
			continue
		}
		states[index].RuntimeTargetName = document.Name
	}
	return nil
}

type containerSummaryBucket struct {
	ID struct {
		Presence biz.Presence `bson:"presence"`
		State    string       `bson:"state"`
		Health   string       `bson:"health"`
	} `bson:"_id"`
	Count int64 `bson:"count"`
}

func (r *MongoViewRepository) containerSummary(
	ctx context.Context,
	filter bson.D,
) (biz.ContainerHealthSummary, error) {
	cursor, err := r.current.Aggregate(ctx, mongo.Pipeline{
		bson.D{{Key: "$match", Value: filter}},
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: bson.D{
				{Key: "presence", Value: "$presence"},
				{Key: "state", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$container.state", ""}}}},
				{Key: "health", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$container.health", ""}}}},
			}},
			{Key: "count", Value: bson.D{{Key: "$sum", Value: 1}}},
		}}},
	})
	if err != nil {
		return biz.ContainerHealthSummary{}, fmt.Errorf("aggregate container health summary: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var buckets []containerSummaryBucket
	if err := cursor.All(ctx, &buckets); err != nil {
		return biz.ContainerHealthSummary{}, fmt.Errorf("decode container health summary: %w", err)
	}
	return summarizeContainers(buckets), nil
}

func summarizeContainers(buckets []containerSummaryBucket) biz.ContainerHealthSummary {
	var summary biz.ContainerHealthSummary
	for _, bucket := range buckets {
		count := bucket.Count
		summary.Total += count
		if bucket.ID.Presence == biz.PresenceAbsent {
			summary.Absent += count
			continue
		}
		summary.Present += count
		switch bucket.ID.State {
		case "running":
			summary.Running += count
		case "restarting":
			summary.Restarting += count
		case "exited", "dead":
			summary.Exited += count
		}
		switch bucket.ID.Health {
		case "healthy":
			summary.Healthy += count
		case "unhealthy":
			summary.Unhealthy += count
		case "starting":
			summary.Starting += count
		default:
			summary.NoHealthcheck += count
		}
	}
	return summary
}

func viewSort() bson.D {
	return bson.D{
		{Key: "runtime_target_id", Value: 1},
		{Key: "kind", Value: 1},
		{Key: "name", Value: 1},
		{Key: "runtime_id", Value: 1},
	}
}

func cursorAfter(cursor viewCursor) bson.A {
	return bson.A{
		bson.D{{Key: "runtime_target_id", Value: bson.D{{Key: "$gt", Value: cursor.RuntimeTargetID}}}},
		bson.D{{Key: "runtime_target_id", Value: cursor.RuntimeTargetID}, {Key: "kind", Value: bson.D{{Key: "$gt", Value: cursor.Kind}}}},
		bson.D{{Key: "runtime_target_id", Value: cursor.RuntimeTargetID}, {Key: "kind", Value: cursor.Kind}, {Key: "name", Value: bson.D{{Key: "$gt", Value: cursor.Name}}}},
		bson.D{{Key: "runtime_target_id", Value: cursor.RuntimeTargetID}, {Key: "kind", Value: cursor.Kind}, {Key: "name", Value: cursor.Name}, {Key: "runtime_id", Value: bson.D{{Key: "$gt", Value: cursor.RuntimeID}}}},
	}
}

func encodeViewCursor(cursor viewCursor) (string, error) {
	payload, err := json.Marshal(cursor)
	if err != nil {
		return "", fmt.Errorf("encode runtime inventory cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func decodeViewCursor(value string) (viewCursor, error) {
	payload, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return viewCursor{}, biz.ErrInvalidViewQuery
	}
	var cursor viewCursor
	if err := json.Unmarshal(payload, &cursor); err != nil || cursor.Version != 1 ||
		cursor.RuntimeTargetID == "" || !cursor.Kind.Valid() ||
		cursor.Name == "" || cursor.RuntimeID == "" {
		return viewCursor{}, biz.ErrInvalidViewQuery
	}
	return cursor, nil
}

var _ biz.ViewRepository = (*MongoViewRepository)(nil)
