package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/identity/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type oidcIdentityDocument struct {
	ID             string    `bson:"_id"`
	Issuer         string    `bson:"issuer"`
	Subject        string    `bson:"subject"`
	OrganizationID string    `bson:"organization_id"`
	UserID         string    `bson:"user_id"`
	EmailAtBinding string    `bson:"email_at_binding"`
	CreatedAt      time.Time `bson:"created_at"`
}

type oidcExchangeDocument struct {
	ID        string    `bson:"_id"`
	TokenHash string    `bson:"token_hash,omitempty"`
	UserID    string    `bson:"user_id"`
	CreatedAt time.Time `bson:"created_at"`
	ExpiresAt time.Time `bson:"expires_at"`
	UsedAt    time.Time `bson:"used_at,omitempty"`
}

func (r *MongoRepository) FindOIDCIdentity(ctx context.Context, issuer, subject string) (biz.OIDCIdentity, error) {
	var document oidcIdentityDocument
	err := r.oidcIdentities.FindOne(ctx, bson.D{{Key: "issuer", Value: issuer}, {Key: "subject", Value: subject}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.OIDCIdentity{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.OIDCIdentity{}, fmt.Errorf("find OIDC identity: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) CreateOIDCIdentity(ctx context.Context, item biz.OIDCIdentity) error {
	_, err := r.oidcIdentities.InsertOne(ctx, oidcIdentityDocument{
		ID: item.ID, Issuer: item.Issuer, Subject: item.Subject,
		OrganizationID: item.OrganizationID, UserID: item.UserID,
		EmailAtBinding: item.EmailAtBinding, CreatedAt: item.CreatedAt,
	})
	if mongo.IsDuplicateKeyError(err) {
		return biz.ErrOIDCIdentityConflict
	}
	if err != nil {
		return fmt.Errorf("create OIDC identity: %w", err)
	}
	return nil
}

func (r *MongoRepository) CreateOIDCExchange(ctx context.Context, item biz.OIDCExchange) error {
	_, err := r.oidcExchanges.InsertOne(ctx, oidcExchangeDocument{
		ID: item.ID, TokenHash: item.TokenHash, UserID: item.UserID,
		CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt,
	})
	if mongo.IsDuplicateKeyError(err) {
		return biz.ErrOIDCInvalid
	}
	if err != nil {
		return fmt.Errorf("create OIDC login exchange: %w", err)
	}
	return nil
}

func (r *MongoRepository) ConsumeOIDCExchange(ctx context.Context, tokenHash string, now time.Time) (biz.OIDCExchange, error) {
	var document oidcExchangeDocument
	err := r.oidcExchanges.FindOneAndUpdate(ctx, bson.D{
		{Key: "token_hash", Value: tokenHash}, {Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now.UTC()}}},
		{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
	}, bson.D{
		{Key: "$set", Value: bson.D{{Key: "used_at", Value: now.UTC()}}},
		{Key: "$unset", Value: bson.D{{Key: "token_hash", Value: ""}}},
	}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.OIDCExchange{}, biz.ErrOIDCInvalid
	}
	if err != nil {
		return biz.OIDCExchange{}, fmt.Errorf("consume OIDC login exchange: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) GetOIDCUser(ctx context.Context, userID string) (biz.User, error) {
	var document userDocument
	err := r.users.FindOne(ctx, bson.D{{Key: "_id", Value: userID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.User{}, fmt.Errorf("find OIDC user: %w", err)
	}
	return document.domain(), nil
}

func (d oidcIdentityDocument) domain() biz.OIDCIdentity {
	return biz.OIDCIdentity{
		ID: d.ID, Issuer: d.Issuer, Subject: d.Subject,
		OrganizationID: d.OrganizationID, UserID: d.UserID,
		EmailAtBinding: d.EmailAtBinding, CreatedAt: d.CreatedAt,
	}
}

func (d oidcExchangeDocument) domain() biz.OIDCExchange {
	return biz.OIDCExchange{
		ID: d.ID, TokenHash: d.TokenHash, UserID: d.UserID,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, UsedAt: d.UsedAt,
	}
}
