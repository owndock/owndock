package data

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	maximumMonitoringRoutes       = 1000
	maximumMonitoringApplications = 1000
)

type RouteMetricIdentity struct {
	Hostname        string
	ProjectID       string
	ApplicationID   string
	ApplicationName string
	EnvironmentID   string
	RuntimeTargetID string
	ManagedHostID   string
}

type RouteResolver interface {
	ResolveMonitoringRoutes(context.Context, string, []string) ([]RouteMetricIdentity, bool, error)
}

type ApplicationMetricIdentity struct {
	ProjectID       string
	ApplicationID   string
	ApplicationName string
}

type ApplicationResolver interface {
	ResolveMonitoringApplications(context.Context, string, []string) ([]ApplicationMetricIdentity, bool, error)
}

type MongoRouteResolver struct {
	routes       *mongo.Collection
	targets      *mongo.Collection
	applications *mongo.Collection
}

func NewMongoRouteResolver(database *mongo.Database) *MongoRouteResolver {
	return &MongoRouteResolver{
		routes:       database.Collection("application_routes"),
		targets:      database.Collection("runtime_targets"),
		applications: database.Collection("product_applications"),
	}
}

func (r *MongoRouteResolver) ResolveMonitoringRoutes(ctx context.Context, organizationID string, projectIDs []string) ([]RouteMetricIdentity, bool, error) {
	if r == nil || organizationID == "" || len(projectIDs) == 0 {
		return []RouteMetricIdentity{}, false, nil
	}
	type routeDocument struct {
		Hostname        string `bson:"hostname"`
		ProjectID       string `bson:"project_id"`
		ApplicationID   string `bson:"application_id"`
		EnvironmentID   string `bson:"environment_id"`
		RuntimeTargetID string `bson:"runtime_target_id"`
	}
	cursor, err := r.routes.Find(ctx, bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: projectIDs}}},
		{Key: "status", Value: bson.D{{Key: "$in", Value: bson.A{"ready", "degraded"}}}},
	}, options.Find().SetProjection(bson.D{{Key: "hostname", Value: 1}, {Key: "project_id", Value: 1},
		{Key: "application_id", Value: 1}, {Key: "environment_id", Value: 1}, {Key: "runtime_target_id", Value: 1}}).
		SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(maximumMonitoringRoutes+1))
	if err != nil {
		return nil, false, fmt.Errorf("find monitoring routes: %w", err)
	}
	defer cursor.Close(ctx)
	var routes []routeDocument
	if err := cursor.All(ctx, &routes); err != nil {
		return nil, false, fmt.Errorf("decode monitoring routes: %w", err)
	}
	truncated := len(routes) > maximumMonitoringRoutes
	if truncated {
		routes = routes[:maximumMonitoringRoutes]
	}
	targetIDs := make([]string, 0, len(routes))
	seen := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		if _, ok := seen[route.RuntimeTargetID]; !ok {
			seen[route.RuntimeTargetID] = struct{}{}
			targetIDs = append(targetIDs, route.RuntimeTargetID)
		}
	}
	if len(targetIDs) == 0 {
		return []RouteMetricIdentity{}, truncated, nil
	}
	type targetDocument struct {
		ID            string `bson:"_id"`
		ManagedHostID string `bson:"managed_host_id"`
	}
	targetCursor, err := r.targets.Find(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: targetIDs}}},
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: projectIDs}}}}, options.Find().
		SetProjection(bson.D{{Key: "managed_host_id", Value: 1}}).SetLimit(int64(len(targetIDs))))
	if err != nil {
		return nil, false, fmt.Errorf("find monitoring route targets: %w", err)
	}
	defer targetCursor.Close(ctx)
	var targets []targetDocument
	if err := targetCursor.All(ctx, &targets); err != nil {
		return nil, false, fmt.Errorf("decode monitoring route targets: %w", err)
	}
	hosts := make(map[string]string, len(targets))
	for _, target := range targets {
		hosts[target.ID] = target.ManagedHostID
	}
	applicationIDs := make([]string, 0, len(routes))
	applicationSeen := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		if _, ok := applicationSeen[route.ApplicationID]; !ok {
			applicationSeen[route.ApplicationID] = struct{}{}
			applicationIDs = append(applicationIDs, route.ApplicationID)
		}
	}
	type applicationDocument struct {
		ID   string `bson:"_id"`
		Name string `bson:"name"`
	}
	applicationCursor, err := r.applications.Find(ctx, bson.D{
		{Key: "_id", Value: bson.D{{Key: "$in", Value: applicationIDs}}},
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: projectIDs}}},
	}, options.Find().SetProjection(bson.D{{Key: "name", Value: 1}}).SetLimit(int64(len(applicationIDs))))
	if err != nil {
		return nil, false, fmt.Errorf("find monitoring route applications: %w", err)
	}
	defer applicationCursor.Close(ctx)
	var applications []applicationDocument
	if err := applicationCursor.All(ctx, &applications); err != nil {
		return nil, false, fmt.Errorf("decode monitoring route applications: %w", err)
	}
	names := make(map[string]string, len(applications))
	for _, application := range applications {
		names[application.ID] = application.Name
	}
	output := make([]RouteMetricIdentity, 0, len(routes))
	for _, route := range routes {
		if managedHostID, applicationName := hosts[route.RuntimeTargetID], names[route.ApplicationID]; managedHostID != "" && applicationName != "" {
			output = append(output, RouteMetricIdentity{Hostname: route.Hostname, ProjectID: route.ProjectID,
				ApplicationID: route.ApplicationID, ApplicationName: applicationName, EnvironmentID: route.EnvironmentID,
				RuntimeTargetID: route.RuntimeTargetID, ManagedHostID: managedHostID})
		}
	}
	return output, truncated, nil
}

func (r *MongoRouteResolver) ResolveMonitoringApplications(
	ctx context.Context,
	organizationID string,
	projectIDs []string,
) ([]ApplicationMetricIdentity, bool, error) {
	if r == nil || organizationID == "" || len(projectIDs) == 0 {
		return []ApplicationMetricIdentity{}, false, nil
	}
	type applicationDocument struct {
		ID        string `bson:"_id"`
		ProjectID string `bson:"project_id"`
		Name      string `bson:"name"`
	}
	cursor, err := r.applications.Find(ctx, bson.D{
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: projectIDs}}},
		{Key: "status", Value: "active"},
	}, options.Find().SetProjection(bson.D{{Key: "project_id", Value: 1}, {Key: "name", Value: 1}}).
		SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).
		SetLimit(maximumMonitoringApplications+1))
	if err != nil {
		return nil, false, fmt.Errorf("find monitoring applications: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []applicationDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, false, fmt.Errorf("decode monitoring applications: %w", err)
	}
	truncated := len(documents) > maximumMonitoringApplications
	if truncated {
		documents = documents[:maximumMonitoringApplications]
	}
	output := make([]ApplicationMetricIdentity, 0, len(documents))
	for _, document := range documents {
		if document.ProjectID == "" || document.ID == "" || document.Name == "" {
			continue
		}
		output = append(output, ApplicationMetricIdentity{
			ProjectID: document.ProjectID, ApplicationID: document.ID, ApplicationName: document.Name,
		})
	}
	return output, truncated, nil
}

var _ RouteResolver = (*MongoRouteResolver)(nil)
var _ ApplicationResolver = (*MongoRouteResolver)(nil)
