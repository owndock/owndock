package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/identity/biz"
	"github.com/owndock/owndock/internal/shared/security"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoRepository struct {
	organizations  *mongo.Collection
	users          *mongo.Collection
	sessions       *mongo.Collection
	loginAttempts  *mongo.Collection
	invitations    *mongo.Collection
	passwordResets *mongo.Collection
	oidcIdentities *mongo.Collection
	oidcExchanges  *mongo.Collection
}

func NewMongoRepository(database *mongo.Database) *MongoRepository {
	return &MongoRepository{
		organizations:  database.Collection("organizations"),
		users:          database.Collection("users"),
		sessions:       database.Collection("sessions"),
		loginAttempts:  database.Collection("login_attempts"),
		invitations:    database.Collection("user_invitations"),
		passwordResets: database.Collection("password_resets"),
		oidcIdentities: database.Collection("oidc_identities"),
		oidcExchanges:  database.Collection("oidc_login_exchanges"),
	}
}

func (r *MongoRepository) CreatePasswordReset(ctx context.Context, item biz.PasswordReset) (biz.PasswordReset, error) {
	lock, err := r.users.UpdateOne(ctx, bson.D{
		{Key: "_id", Value: item.UserID}, {Key: "organization_id", Value: item.OrganizationID},
		{Key: "disabled", Value: bson.D{{Key: "$ne", Value: true}}},
	}, bson.D{{Key: "$inc", Value: bson.D{{Key: "password_reset_revision", Value: 1}}}})
	if err != nil {
		return biz.PasswordReset{}, fmt.Errorf("lock password reset set: %w", err)
	}
	if lock.MatchedCount != 1 {
		return biz.PasswordReset{}, biz.ErrNotFound
	}
	if _, err := r.passwordResets.UpdateMany(ctx, bson.D{
		{Key: "organization_id", Value: item.OrganizationID}, {Key: "user_id", Value: item.UserID},
		{Key: "status", Value: biz.PasswordResetStatusActive},
	}, bson.D{
		{Key: "$set", Value: bson.D{{Key: "status", Value: biz.PasswordResetStatusRevoked}}},
		{Key: "$unset", Value: bson.D{{Key: "token_hash", Value: ""}}},
	}); err != nil {
		return biz.PasswordReset{}, fmt.Errorf("revoke prior password resets: %w", err)
	}
	if _, err := r.passwordResets.InsertOne(ctx, passwordResetDocumentFromDomain(item)); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return biz.PasswordReset{}, biz.ErrInvalidPasswordReset
		}
		return biz.PasswordReset{}, fmt.Errorf("insert password reset: %w", err)
	}
	return item, nil
}

func (r *MongoRepository) FindPasswordResetByTokenHash(ctx context.Context, tokenHash string,
	now time.Time) (biz.PasswordReset, error) {
	var document passwordResetDocument
	err := r.passwordResets.FindOne(ctx, bson.D{
		{Key: "token_hash", Value: tokenHash}, {Key: "status", Value: biz.PasswordResetStatusActive},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now.UTC()}}},
	}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.PasswordReset{}, biz.ErrInvalidPasswordReset
	}
	if err != nil {
		return biz.PasswordReset{}, fmt.Errorf("find password reset token: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) ConsumePasswordReset(ctx context.Context, consumed biz.PasswordReset,
	expectedVersion uint64, expectedPasswordHash, newPasswordHash string) (int64, error) {
	result, err := r.passwordResets.ReplaceOne(ctx, bson.D{
		{Key: "_id", Value: consumed.ID}, {Key: "organization_id", Value: consumed.OrganizationID},
		{Key: "user_id", Value: consumed.UserID}, {Key: "status", Value: biz.PasswordResetStatusActive},
		{Key: "version", Value: expectedVersion},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: consumed.UsedAt}}},
	}, passwordResetDocumentFromDomain(consumed))
	if err != nil {
		return 0, fmt.Errorf("consume password reset: %w", err)
	}
	if result.MatchedCount != 1 {
		return 0, biz.ErrInvalidPasswordReset
	}
	userResult, err := r.users.UpdateOne(ctx, bson.D{
		{Key: "_id", Value: consumed.UserID}, {Key: "organization_id", Value: consumed.OrganizationID},
		{Key: "password_hash", Value: expectedPasswordHash},
		{Key: "disabled", Value: bson.D{{Key: "$ne", Value: true}}},
	}, bson.D{
		{Key: "$set", Value: bson.D{{Key: "password_hash", Value: newPasswordHash}}},
		{Key: "$inc", Value: bson.D{{Key: "session_revision", Value: 1}}},
	})
	if err != nil {
		return 0, fmt.Errorf("reset password: %w", err)
	}
	if userResult.MatchedCount != 1 {
		return 0, biz.ErrPasswordConflict
	}
	revoked, err := r.sessions.DeleteMany(ctx, bson.D{{Key: "user_id", Value: consumed.UserID}})
	if err != nil {
		return 0, fmt.Errorf("revoke sessions after password reset: %w", err)
	}
	return revoked.DeletedCount, nil
}

func (r *MongoRepository) ListUsers(ctx context.Context, organizationID string) ([]biz.User, error) {
	cursor, err := r.users.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}},
		options.Find().SetProjection(bson.D{{Key: "password_hash", Value: 0}}).
			SetSort(bson.D{{Key: "email_normalized", Value: 1}, {Key: "_id", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("find organization users: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []userDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode organization users: %w", err)
	}
	items := make([]biz.User, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
		items[index].PasswordHash = ""
	}
	return items, nil
}

func (r *MongoRepository) CreateInvitation(ctx context.Context, item biz.Invitation) (biz.Invitation, error) {
	if _, err := r.invitations.InsertOne(ctx, invitationDocumentFromDomain(item)); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return biz.Invitation{}, biz.ErrInvalidInvitation
		}
		return biz.Invitation{}, fmt.Errorf("insert user invitation: %w", err)
	}
	return item, nil
}

func (r *MongoRepository) ListInvitations(ctx context.Context, organizationID string) ([]biz.Invitation, error) {
	cursor, err := r.invitations.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}},
		options.Find().SetProjection(bson.D{{Key: "token_hash", Value: 0}}).
			SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}))
	if err != nil {
		return nil, fmt.Errorf("find user invitations: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []invitationDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode user invitations: %w", err)
	}
	items := make([]biz.Invitation, len(documents))
	for index, document := range documents {
		items[index] = document.domain().Safe()
	}
	return items, nil
}

func (r *MongoRepository) GetInvitation(ctx context.Context, organizationID, invitationID string) (biz.Invitation, error) {
	var document invitationDocument
	err := r.invitations.FindOne(ctx, bson.D{{Key: "_id", Value: invitationID},
		{Key: "organization_id", Value: organizationID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Invitation{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Invitation{}, fmt.Errorf("find user invitation: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) FindInvitationByTokenHash(ctx context.Context, tokenHash string,
	now time.Time) (biz.Invitation, error) {
	var document invitationDocument
	err := r.invitations.FindOne(ctx, bson.D{
		{Key: "token_hash", Value: tokenHash}, {Key: "status", Value: biz.InvitationStatusActive},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now.UTC()}}},
	}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Invitation{}, biz.ErrInvalidInvitation
	}
	if err != nil {
		return biz.Invitation{}, fmt.Errorf("find invitation token: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) AcceptInvitation(ctx context.Context, accepted biz.Invitation,
	expectedVersion uint64, user biz.User, session biz.Session) error {
	result, err := r.invitations.ReplaceOne(ctx, bson.D{
		{Key: "_id", Value: accepted.ID}, {Key: "organization_id", Value: accepted.OrganizationID},
		{Key: "status", Value: biz.InvitationStatusActive}, {Key: "version", Value: expectedVersion},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: accepted.AcceptedAt}}},
	}, invitationDocumentFromDomain(accepted))
	if err != nil {
		return fmt.Errorf("accept user invitation: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.ErrInvalidInvitation
	}
	if _, err := r.users.InsertOne(ctx, userDocumentFromDomain(user)); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrUserAlreadyExists
		}
		return fmt.Errorf("insert invited user: %w", err)
	}
	return r.createSession(ctx, session)
}

func (r *MongoRepository) RevokeInvitation(ctx context.Context, revoked biz.Invitation,
	expectedVersion uint64) (biz.Invitation, error) {
	result, err := r.invitations.ReplaceOne(ctx, bson.D{
		{Key: "_id", Value: revoked.ID}, {Key: "organization_id", Value: revoked.OrganizationID},
		{Key: "status", Value: biz.InvitationStatusActive}, {Key: "version", Value: expectedVersion},
	}, invitationDocumentFromDomain(revoked))
	if err != nil {
		return biz.Invitation{}, fmt.Errorf("revoke user invitation: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.Invitation{}, biz.ErrInvalidInvitation
	}
	return revoked, nil
}

func (r *MongoRepository) HasUsers(ctx context.Context) (bool, error) {
	count, err := r.users.CountDocuments(ctx, bson.D{}, nil)
	if err != nil {
		return false, fmt.Errorf("count users: %w", err)
	}
	return count > 0, nil
}

func (r *MongoRepository) CreateBootstrap(
	ctx context.Context,
	organization biz.Organization,
	user biz.User,
	session biz.Session,
) error {
	if _, err := r.organizations.InsertOne(ctx, organizationDocument{
		ID: organization.ID, SingletonKey: "default", Name: organization.Name, Version: organization.Version,
		CreatedBy: organization.CreatedBy, UpdatedBy: organization.UpdatedBy,
		CreatedAt: organization.CreatedAt, UpdatedAt: organization.UpdatedAt,
	}); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrAlreadyBootstrapped
		}
		return fmt.Errorf("insert organization: %w", err)
	}
	if _, err := r.users.InsertOne(ctx, userDocumentFromDomain(user)); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrAlreadyBootstrapped
		}
		return fmt.Errorf("insert owner: %w", err)
	}
	if err := r.createSession(ctx, session); err != nil {
		return err
	}
	return nil
}

func (r *MongoRepository) GetOrganization(ctx context.Context, organizationID string) (biz.Organization, error) {
	var document organizationDocument
	err := r.organizations.FindOne(ctx, bson.D{{Key: "_id", Value: organizationID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Organization{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Organization{}, fmt.Errorf("find organization: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) UpdateOrganization(ctx context.Context, organization biz.Organization, expectedVersion uint64) (biz.Organization, error) {
	result, err := r.organizations.ReplaceOne(ctx, bson.D{
		{Key: "_id", Value: organization.ID}, {Key: "version", Value: expectedVersion},
	}, organizationDocumentFromDomain(organization))
	if err != nil {
		return biz.Organization{}, fmt.Errorf("update organization: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.Organization{}, biz.ErrOrganizationConflict
	}
	return organization, nil
}

func (r *MongoRepository) FindUserByEmail(ctx context.Context, normalizedEmail string) (biz.User, error) {
	var document userDocument
	err := r.users.FindOne(ctx, bson.D{{Key: "email_normalized", Value: normalizedEmail}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.User{}, fmt.Errorf("find user by email: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) GetUserCredential(
	ctx context.Context,
	organizationID, userID string,
) (biz.User, error) {
	var document userDocument
	err := r.users.FindOne(ctx, bson.D{
		{Key: "_id", Value: userID}, {Key: "organization_id", Value: organizationID},
	}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.User{}, fmt.Errorf("find user credential: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) UpdateUserProfile(
	ctx context.Context, organizationID, userID, displayName, locale string,
) (biz.User, error) {
	set := bson.D{{Key: "display_name", Value: displayName}}
	if locale != "" {
		set = append(set, bson.E{Key: "locale", Value: locale})
	}
	var document userDocument
	err := r.users.FindOneAndUpdate(ctx, bson.D{
		{Key: "_id", Value: userID}, {Key: "organization_id", Value: organizationID},
	}, bson.D{{Key: "$set", Value: set}},
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.User{}, fmt.Errorf("update user display name: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) GetOrganizationUser(
	ctx context.Context, organizationID, userID string,
) (biz.User, error) {
	var document userDocument
	err := r.users.FindOne(ctx, bson.D{
		{Key: "_id", Value: userID}, {Key: "organization_id", Value: organizationID},
	}, options.FindOne().SetProjection(bson.D{{Key: "password_hash", Value: 0}})).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.User{}, fmt.Errorf("find organization user: %w", err)
	}
	item := document.domain()
	item.PasswordHash = ""
	return item, nil
}

func (r *MongoRepository) SetUserDisabled(ctx context.Context, organizationID, userID,
	actorID string, now time.Time, disabled bool) (biz.User, int64, error) {
	filter := bson.D{
		{Key: "_id", Value: userID}, {Key: "organization_id", Value: organizationID},
		{Key: "role", Value: bson.D{{Key: "$ne", Value: security.RoleOwner}}},
	}
	update := bson.D{{Key: "$inc", Value: bson.D{{Key: "session_revision", Value: 1}}}}
	if disabled {
		filter = append(filter, bson.E{Key: "disabled", Value: bson.D{{Key: "$ne", Value: true}}})
		update = append(update, bson.E{Key: "$set", Value: bson.D{
			{Key: "disabled", Value: true}, {Key: "disabled_by", Value: actorID},
			{Key: "disabled_at", Value: now.UTC()},
		}})
	} else {
		filter = append(filter, bson.E{Key: "disabled", Value: true})
		update = append(update, bson.E{Key: "$unset", Value: bson.D{
			{Key: "disabled", Value: ""}, {Key: "disabled_by", Value: ""},
			{Key: "disabled_at", Value: ""},
		}})
	}
	var document userDocument
	err := r.users.FindOneAndUpdate(ctx, filter, update,
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.User{}, 0, biz.ErrUserStatusConflict
	}
	if err != nil {
		return biz.User{}, 0, fmt.Errorf("update user disabled state: %w", err)
	}
	var revoked int64
	if disabled {
		if _, revokeErr := r.passwordResets.UpdateMany(ctx, bson.D{
			{Key: "organization_id", Value: organizationID}, {Key: "user_id", Value: userID},
			{Key: "status", Value: biz.PasswordResetStatusActive},
		}, bson.D{
			{Key: "$set", Value: bson.D{{Key: "status", Value: biz.PasswordResetStatusRevoked}}},
			{Key: "$unset", Value: bson.D{{Key: "token_hash", Value: ""}}},
		}); revokeErr != nil {
			return biz.User{}, 0, fmt.Errorf("revoke disabled user password resets: %w", revokeErr)
		}
		result, deleteErr := r.sessions.DeleteMany(ctx, bson.D{{Key: "user_id", Value: userID}})
		if deleteErr != nil {
			return biz.User{}, 0, fmt.Errorf("revoke disabled user sessions: %w", deleteErr)
		}
		revoked = result.DeletedCount
	}
	return document.domain(), revoked, nil
}

func (r *MongoRepository) CreateSession(
	ctx context.Context,
	session biz.Session,
	expectedPasswordHash string,
	now time.Time,
	maximumActive int,
) error {
	if maximumActive < 1 {
		return fmt.Errorf("active session limit is invalid")
	}
	// Serialize session creation per user inside the caller's transaction.
	// Without this write, two concurrent logins could both observe room below
	// the cap and commit more than maximumActive sessions (write skew).
	lock, err := r.users.UpdateOne(
		ctx,
		bson.D{{Key: "_id", Value: session.UserID},
			{Key: "password_hash", Value: expectedPasswordHash},
			{Key: "disabled", Value: bson.D{{Key: "$ne", Value: true}}}},
		bson.D{{Key: "$inc", Value: bson.D{
			{Key: "session_revision", Value: 1},
		}}},
	)
	if err != nil {
		return fmt.Errorf("lock user session set: %w", err)
	}
	if lock.MatchedCount != 1 {
		return biz.ErrInvalidCredentials
	}
	if err := r.createSession(ctx, session); err != nil {
		return err
	}
	cursor, err := r.sessions.Find(
		ctx,
		bson.D{
			{Key: "user_id", Value: session.UserID},
			{Key: "expires_at", Value: bson.D{
				{Key: "$gt", Value: now.UTC()},
			}},
		},
		options.Find().
			SetProjection(bson.D{{Key: "_id", Value: 1}}).
			SetSort(bson.D{
				{Key: "created_at", Value: -1},
				{Key: "_id", Value: -1},
			}).
			SetSkip(int64(maximumActive)),
	)
	if err != nil {
		return fmt.Errorf("find excess sessions: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var excess []struct {
		ID string `bson:"_id"`
	}
	if err := cursor.All(ctx, &excess); err != nil {
		return fmt.Errorf("decode excess sessions: %w", err)
	}
	if len(excess) == 0 {
		return nil
	}
	ids := make(bson.A, len(excess))
	for index, item := range excess {
		ids[index] = item.ID
	}
	if _, err := r.sessions.DeleteMany(ctx, bson.D{
		{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}},
		{Key: "user_id", Value: session.UserID},
	}); err != nil {
		return fmt.Errorf("remove excess sessions: %w", err)
	}
	return nil
}

func (r *MongoRepository) ChangePassword(
	ctx context.Context,
	organizationID, userID, expectedPasswordHash, newPasswordHash, currentSessionID string,
) (int64, error) {
	result, err := r.users.UpdateOne(ctx, bson.D{
		{Key: "_id", Value: userID}, {Key: "organization_id", Value: organizationID},
		{Key: "password_hash", Value: expectedPasswordHash},
	}, bson.D{
		{Key: "$set", Value: bson.D{{Key: "password_hash", Value: newPasswordHash}}},
		{Key: "$inc", Value: bson.D{{Key: "session_revision", Value: 1}}},
	})
	if err != nil {
		return 0, fmt.Errorf("change password: %w", err)
	}
	if result.MatchedCount != 1 {
		return 0, biz.ErrPasswordConflict
	}
	revoked, err := r.sessions.DeleteMany(ctx, bson.D{
		{Key: "user_id", Value: userID}, {Key: "_id", Value: bson.D{{Key: "$ne", Value: currentSessionID}}},
	})
	if err != nil {
		return 0, fmt.Errorf("revoke sessions after password change: %w", err)
	}
	return revoked.DeletedCount, nil
}

func (r *MongoRepository) createSession(ctx context.Context, session biz.Session) error {
	_, err := r.sessions.InsertOne(ctx, sessionDocument{
		ID: session.ID, UserID: session.UserID, TokenHash: session.TokenHash,
		CreatedAt: session.CreatedAt, ExpiresAt: session.ExpiresAt,
	})
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

func (r *MongoRepository) FindSession(ctx context.Context, tokenHash string, now time.Time) (biz.Session, biz.User, error) {
	var session sessionDocument
	err := r.sessions.FindOne(ctx, bson.D{
		{Key: "token_hash", Value: tokenHash},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now.UTC()}}},
	}).Decode(&session)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Session{}, biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Session{}, biz.User{}, fmt.Errorf("find session: %w", err)
	}
	var user userDocument
	err = r.users.FindOne(ctx, bson.D{{Key: "_id", Value: session.UserID}}).Decode(&user)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Session{}, biz.User{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Session{}, biz.User{}, fmt.Errorf("find session user: %w", err)
	}
	return session.domain(), user.domain(), nil
}

func (r *MongoRepository) ListSessions(
	ctx context.Context,
	userID string,
	now time.Time,
) ([]biz.Session, error) {
	cursor, err := r.sessions.Find(
		ctx,
		bson.D{
			{Key: "user_id", Value: userID},
			{Key: "expires_at", Value: bson.D{
				{Key: "$gt", Value: now.UTC()},
			}},
		},
		options.Find().SetSort(bson.D{
			{Key: "created_at", Value: -1},
			{Key: "_id", Value: -1},
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("find user sessions: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []sessionDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode user sessions: %w", err)
	}
	result := make([]biz.Session, len(documents))
	for index, document := range documents {
		result[index] = document.domain()
	}
	return result, nil
}

func (r *MongoRepository) DeleteSession(ctx context.Context, sessionID, userID string) error {
	result, err := r.sessions.DeleteOne(ctx, bson.D{{Key: "_id", Value: sessionID}, {Key: "user_id", Value: userID}})
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	if result.DeletedCount == 0 {
		return biz.ErrNotFound
	}
	return nil
}

func (r *MongoRepository) DeleteUserSessions(ctx context.Context, userID string) (int64, error) {
	result, err := r.sessions.DeleteMany(ctx, bson.D{{Key: "user_id", Value: userID}})
	if err != nil {
		return 0, fmt.Errorf("delete user sessions: %w", err)
	}
	return result.DeletedCount, nil
}

var _ biz.AdministrativeSessionRepository = (*MongoRepository)(nil)

type organizationDocument struct {
	ID           string    `bson:"_id"`
	SingletonKey string    `bson:"singleton_key"`
	Name         string    `bson:"name"`
	Version      uint64    `bson:"version"`
	CreatedBy    string    `bson:"created_by,omitempty"`
	UpdatedBy    string    `bson:"updated_by,omitempty"`
	CreatedAt    time.Time `bson:"created_at"`
	UpdatedAt    time.Time `bson:"updated_at"`
}

func organizationDocumentFromDomain(item biz.Organization) organizationDocument {
	return organizationDocument{
		ID: item.ID, SingletonKey: "default", Name: item.Name, Version: item.Version,
		CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

func (d organizationDocument) domain() biz.Organization {
	return biz.Organization{
		ID: d.ID, Name: d.Name, Version: d.Version, CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy,
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

type userDocument struct {
	ID              string        `bson:"_id"`
	OrganizationID  string        `bson:"organization_id"`
	Email           string        `bson:"email"`
	EmailNormalized string        `bson:"email_normalized"`
	DisplayName     string        `bson:"display_name,omitempty"`
	Locale          string        `bson:"locale,omitempty"`
	PasswordHash    string        `bson:"password_hash"`
	Role            security.Role `bson:"role"`
	CreatedAt       time.Time     `bson:"created_at"`
	Disabled        bool          `bson:"disabled,omitempty"`
	DisabledBy      string        `bson:"disabled_by,omitempty"`
	DisabledAt      time.Time     `bson:"disabled_at,omitempty"`
}

func userDocumentFromDomain(user biz.User) userDocument {
	return userDocument{
		ID: user.ID, OrganizationID: user.OrganizationID,
		Email: user.Email, EmailNormalized: user.EmailNormalized,
		DisplayName: user.DisplayName, Locale: user.Locale,
		PasswordHash: user.PasswordHash, Role: user.Role, CreatedAt: user.CreatedAt,
		Disabled: user.Disabled, DisabledBy: user.DisabledBy, DisabledAt: user.DisabledAt,
	}
}

func (d userDocument) domain() biz.User {
	return biz.User{
		ID: d.ID, OrganizationID: d.OrganizationID,
		Email: d.Email, EmailNormalized: d.EmailNormalized,
		DisplayName: d.DisplayName, Locale: d.Locale,
		PasswordHash: d.PasswordHash, Role: d.Role, CreatedAt: d.CreatedAt,
		Disabled: d.Disabled, DisabledBy: d.DisabledBy, DisabledAt: d.DisabledAt,
	}
}

type sessionDocument struct {
	ID        string    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	TokenHash string    `bson:"token_hash"`
	CreatedAt time.Time `bson:"created_at"`
	ExpiresAt time.Time `bson:"expires_at"`
}

type invitationDocument struct {
	ID              string               `bson:"_id"`
	OrganizationID  string               `bson:"organization_id"`
	Email           string               `bson:"email"`
	EmailNormalized string               `bson:"email_normalized"`
	TokenHash       string               `bson:"token_hash,omitempty"`
	Status          biz.InvitationStatus `bson:"status"`
	Version         uint64               `bson:"version"`
	InvitedBy       string               `bson:"invited_by"`
	CreatedAt       time.Time            `bson:"created_at"`
	ExpiresAt       time.Time            `bson:"expires_at"`
	AcceptedBy      string               `bson:"accepted_by,omitempty"`
	AcceptedAt      time.Time            `bson:"accepted_at,omitempty"`
	RevokedBy       string               `bson:"revoked_by,omitempty"`
	RevokedAt       time.Time            `bson:"revoked_at,omitempty"`
}

type passwordResetDocument struct {
	ID             string                  `bson:"_id"`
	OrganizationID string                  `bson:"organization_id"`
	UserID         string                  `bson:"user_id"`
	TokenHash      string                  `bson:"token_hash,omitempty"`
	Status         biz.PasswordResetStatus `bson:"status"`
	Version        uint64                  `bson:"version"`
	CreatedBy      string                  `bson:"created_by"`
	CreatedAt      time.Time               `bson:"created_at"`
	ExpiresAt      time.Time               `bson:"expires_at"`
	UsedAt         time.Time               `bson:"used_at,omitempty"`
}

func passwordResetDocumentFromDomain(item biz.PasswordReset) passwordResetDocument {
	return passwordResetDocument{
		ID: item.ID, OrganizationID: item.OrganizationID, UserID: item.UserID,
		TokenHash: item.TokenHash, Status: item.Status, Version: item.Version,
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt,
		UsedAt: item.UsedAt,
	}
}

func (d passwordResetDocument) domain() biz.PasswordReset {
	return biz.PasswordReset{
		ID: d.ID, OrganizationID: d.OrganizationID, UserID: d.UserID,
		TokenHash: d.TokenHash, Status: d.Status, Version: d.Version,
		CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
		UsedAt: d.UsedAt,
	}
}

func invitationDocumentFromDomain(item biz.Invitation) invitationDocument {
	return invitationDocument{
		ID: item.ID, OrganizationID: item.OrganizationID, Email: item.Email,
		EmailNormalized: item.EmailNormalized, TokenHash: item.TokenHash,
		Status: item.Status, Version: item.Version, InvitedBy: item.InvitedBy,
		CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt,
		AcceptedBy: item.AcceptedBy, AcceptedAt: item.AcceptedAt,
		RevokedBy: item.RevokedBy, RevokedAt: item.RevokedAt,
	}
}

func (d invitationDocument) domain() biz.Invitation {
	return biz.Invitation{
		ID: d.ID, OrganizationID: d.OrganizationID, Email: d.Email,
		EmailNormalized: d.EmailNormalized, TokenHash: d.TokenHash,
		Status: d.Status, Version: d.Version, InvitedBy: d.InvitedBy,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
		AcceptedBy: d.AcceptedBy, AcceptedAt: d.AcceptedAt,
		RevokedBy: d.RevokedBy, RevokedAt: d.RevokedAt,
	}
}

var _ biz.PasswordResetRepository = (*MongoRepository)(nil)

func (d sessionDocument) domain() biz.Session {
	return biz.Session{
		ID: d.ID, UserID: d.UserID, TokenHash: d.TokenHash,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
	}
}
