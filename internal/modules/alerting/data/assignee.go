package data

import (
	"context"
	"fmt"

	"github.com/owndock/owndock/internal/shared/security"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type AssigneeResolver struct {
	users   *mongo.Collection
	members *mongo.Collection
}

func NewAssigneeResolver(database *mongo.Database) *AssigneeResolver {
	return &AssigneeResolver{users: database.Collection("users"), members: database.Collection("project_members")}
}

func (r *AssigneeResolver) CanAssign(ctx context.Context, organizationID, projectID, userID string) (bool, error) {
	var user struct {
		Role security.Role `bson:"role"`
	}
	err := r.users.FindOne(ctx, bson.D{{Key: "_id", Value: userID},
		{Key: "organization_id", Value: organizationID}}, options.FindOne().SetProjection(bson.D{{Key: "role", Value: 1}})).Decode(&user)
	if err == mongo.ErrNoDocuments {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve alert assignee: %w", err)
	}
	if user.Role == security.RoleOwner {
		return true, nil
	}
	if !user.Role.Valid() {
		return false, nil
	}
	count, err := r.members.CountDocuments(ctx, bson.D{{Key: "organization_id", Value: organizationID},
		{Key: "project_id", Value: projectID}, {Key: "user_id", Value: userID}}, options.Count().SetLimit(1))
	if err != nil {
		return false, fmt.Errorf("resolve alert assignee membership: %w", err)
	}
	return count == 1, nil
}
