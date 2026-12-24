// Package mongopage adds bounded keyset pagination to existing authorized queries.
package mongopage

import (
	"context"
	"regexp"

	"github.com/owndock/owndock/internal/shared/listpage"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func Find(ctx context.Context, c *mongo.Collection, filter bson.D, opts *options.FindOptionsBuilder, fields ...string) (*mongo.Cursor, error) {
	q, ok := listpage.From(ctx, c.Name())
	if !ok {
		return c.Find(ctx, filter, opts)
	}
	constraints := bson.D{}
	if q.After != "" {
		constraints = append(constraints, bson.E{Key: "$gt", Value: q.After})
	}
	if q.ID != "" {
		constraints = append(constraints, bson.E{Key: "$eq", Value: q.ID})
	}
	if q.AllowedProjects != nil {
		constraints = append(constraints, bson.E{Key: "$in", Value: q.AllowedProjects})
	}
	if len(constraints) > 0 {
		filter = append(filter, bson.E{Key: "_id", Value: constraints})
	}
	if q.ApplicationID != "" {
		filter = append(filter, bson.E{Key: "scopes.application_id", Value: q.ApplicationID})
	}
	if q.Collection == "environments" && q.ApplicationID == "" {
		filter = append(filter, bson.E{Key: "scopes.0", Value: bson.M{"$exists": true}})
	}
	switch q.Eligibility {
	case "online", "succeeded":
		filter = append(filter, bson.E{Key: "status", Value: q.Eligibility})
	case "activeHost":
		filter = append(filter, bson.E{Key: "status", Value: bson.M{"$ne": "disabled"}})
	case "readyAgent":
		filter = append(filter, bson.E{Key: "connection_mode", Value: "agent"})
		fallthrough
	case "ready", "readySource":
		filter = append(filter, bson.E{Key: "status", Value: "ready"})
	case "enabled":
		filter = append(filter, bson.E{Key: "enabled", Value: true})
	case "development":
		filter = append(filter, bson.E{Key: "stage", Value: "development"})
	}
	if q.Search != "" {
		re := bson.Regex{Pattern: regexp.QuoteMeta(q.Search), Options: "i"}
		matches := bson.A{bson.D{{Key: "_id", Value: re}}}
		for _, field := range fields {
			matches = append(matches, bson.D{{Key: field, Value: re}})
		}
		filter = append(filter, bson.E{Key: "$or", Value: matches})
	}
	return c.Find(ctx, filter, opts.SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(q.Limit+1)))
}
