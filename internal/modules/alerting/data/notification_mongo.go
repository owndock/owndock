package data

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	notificationEventPending    = "pending"
	notificationEventProcessing = "processing"
	notificationEventCompleted  = "completed"
	notificationEventDead       = "dead"
)

type notificationChannelDocument struct {
	ID                  string                      `bson:"_id"`
	OrganizationID      string                      `bson:"organization_id"`
	ProjectID           string                      `bson:"project_id"`
	Name                string                      `bson:"name"`
	NameNormalized      string                      `bson:"name_normalized"`
	Kind                biz.ChannelKind             `bson:"kind"`
	Enabled             bool                        `bson:"enabled"`
	Events              []biz.NotificationEventKind `bson:"events"`
	EndpointRef         string                      `bson:"endpoint_ref"`
	SigningSecretRef    string                      `bson:"signing_secret_ref,omitempty"`
	VerifiedAt          *time.Time                  `bson:"verified_at,omitempty"`
	VerifiedBy          string                      `bson:"verified_by,omitempty"`
	VerificationBinding string                      `bson:"verification_binding,omitempty"`
	Version             uint64                      `bson:"version"`
	CreatedBy           string                      `bson:"created_by"`
	UpdatedBy           string                      `bson:"updated_by"`
	CreatedAt           time.Time                   `bson:"created_at"`
	UpdatedAt           time.Time                   `bson:"updated_at"`
}

func notificationChannelDocumentFromDomain(item biz.NotificationChannel) notificationChannelDocument {
	return notificationChannelDocument{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, NameNormalized: strings.ToLower(item.Name), Kind: item.Kind,
		Enabled: item.Enabled, Events: append([]biz.NotificationEventKind(nil), item.Events...),
		EndpointRef: item.EndpointRef, SigningSecretRef: item.SigningSecretRef,
		VerifiedAt: item.VerifiedAt, VerifiedBy: item.VerifiedBy,
		VerificationBinding: item.VerificationBinding, Version: item.Version,
		CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

func (d notificationChannelDocument) domain() biz.NotificationChannel {
	return biz.NotificationChannel{
		ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID, Name: d.Name,
		Kind: d.Kind, Enabled: d.Enabled, Events: append([]biz.NotificationEventKind(nil), d.Events...),
		EndpointRef: d.EndpointRef, SigningSecretRef: d.SigningSecretRef,
		VerifiedAt: d.VerifiedAt, VerifiedBy: d.VerifiedBy,
		VerificationBinding: d.VerificationBinding, Version: d.Version,
		CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

type notificationEventDocument struct {
	ID             string                    `bson:"_id"`
	OrganizationID string                    `bson:"organization_id"`
	ProjectID      string                    `bson:"project_id"`
	IncidentID     string                    `bson:"incident_id"`
	Event          biz.NotificationEventKind `bson:"event"`
	Status         string                    `bson:"status"`
	Attempts       int                       `bson:"attempts"`
	NextAttemptAt  time.Time                 `bson:"next_attempt_at"`
	LeaseOwner     string                    `bson:"lease_owner,omitempty"`
	LeaseUntil     time.Time                 `bson:"lease_until,omitempty"`
	CreatedAt      time.Time                 `bson:"created_at"`
	UpdatedAt      time.Time                 `bson:"updated_at"`
	CompletedAt    *time.Time                `bson:"completed_at,omitempty"`
	ExpiresAt      time.Time                 `bson:"expires_at"`
}

func (d notificationEventDocument) domain() biz.NotificationOutboxEvent {
	return biz.NotificationOutboxEvent{
		ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		IncidentID: d.IncidentID, Event: d.Event, Attempts: d.Attempts,
		LeaseOwner: d.LeaseOwner, LeaseUntil: d.LeaseUntil, CreatedAt: d.CreatedAt,
	}
}

type notificationDeliveryDocument struct {
	ID             string                    `bson:"_id"`
	OrganizationID string                    `bson:"organization_id"`
	ProjectID      string                    `bson:"project_id"`
	IncidentID     string                    `bson:"incident_id"`
	EventID        string                    `bson:"event_id"`
	Event          biz.NotificationEventKind `bson:"event"`
	ChannelID      string                    `bson:"channel_id"`
	ChannelName    string                    `bson:"channel_name"`
	Status         biz.DeliveryStatus        `bson:"status"`
	Attempts       int                       `bson:"attempts"`
	HTTPStatus     int                       `bson:"http_status,omitempty"`
	ErrorCode      string                    `bson:"error_code,omitempty"`
	RetryScheduled bool                      `bson:"retry_scheduled"`
	LastAttemptAt  *time.Time                `bson:"last_attempt_at,omitempty"`
	DeliveredAt    *time.Time                `bson:"delivered_at,omitempty"`
	CreatedAt      time.Time                 `bson:"created_at"`
	UpdatedAt      time.Time                 `bson:"updated_at"`
	ExpiresAt      time.Time                 `bson:"expires_at"`
}

func notificationDeliveryDocumentFromDomain(item biz.NotificationDelivery) notificationDeliveryDocument {
	return notificationDeliveryDocument{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		IncidentID: item.IncidentID, EventID: item.EventID, Event: item.Event,
		ChannelID: item.ChannelID, ChannelName: item.ChannelName, Status: item.Status,
		Attempts: item.Attempts, HTTPStatus: item.HTTPStatus, ErrorCode: item.ErrorCode,
		RetryScheduled: item.RetryScheduled,
		LastAttemptAt:  item.LastAttemptAt, DeliveredAt: item.DeliveredAt,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt, ExpiresAt: item.CreatedAt.Add(90 * 24 * time.Hour),
	}
}

func (d notificationDeliveryDocument) domain() biz.NotificationDelivery {
	return biz.NotificationDelivery{
		ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		IncidentID: d.IncidentID, EventID: d.EventID, Event: d.Event,
		ChannelID: d.ChannelID, ChannelName: d.ChannelName, Status: d.Status,
		Attempts: d.Attempts, HTTPStatus: d.HTTPStatus, ErrorCode: d.ErrorCode,
		RetryScheduled: d.RetryScheduled,
		LastAttemptAt:  d.LastAttemptAt, DeliveredAt: d.DeliveredAt,
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

func (r *MongoRepository) CreateChannel(ctx context.Context, item biz.NotificationChannel, event sharedaudit.Event) (biz.NotificationChannel, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		count, err := r.channels.CountDocuments(tx, bson.D{{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID}})
		if err != nil {
			return fmt.Errorf("count alert notification channels: %w", err)
		}
		if count >= biz.MaximumChannelsPerProject {
			return biz.ErrInvalidNotification
		}
		if _, err := r.channels.InsertOne(tx, notificationChannelDocumentFromDomain(item)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert alert notification channel: %w", err)
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) SaveChannel(ctx context.Context, item biz.NotificationChannel, expectedVersion uint64, event sharedaudit.Event) (biz.NotificationChannel, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		result, err := r.channels.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID},
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "version", Value: expectedVersion}}, notificationChannelDocumentFromDomain(item))
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrConflict
		}
		if err != nil {
			return fmt.Errorf("save alert notification channel: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) ListChannels(ctx context.Context, organizationID, projectID string) ([]biz.NotificationChannel, error) {
	cursor, err := r.channels.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(biz.MaximumChannelsPerProject+1))
	if err != nil {
		return nil, fmt.Errorf("find alert notification channels: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []notificationChannelDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert notification channels: %w", err)
	}
	if len(documents) > biz.MaximumChannelsPerProject {
		return nil, biz.ErrInvalidNotification
	}
	items := make([]biz.NotificationChannel, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) GetChannel(ctx context.Context, organizationID, projectID, channelID string) (biz.NotificationChannel, error) {
	var document notificationChannelDocument
	err := r.channels.FindOne(ctx, bson.D{{Key: "_id", Value: channelID}, {Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.NotificationChannel{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.NotificationChannel{}, fmt.Errorf("find alert notification channel: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) ListDeliveries(ctx context.Context, organizationID, incidentID string, limit int) ([]biz.NotificationDelivery, error) {
	cursor, err := r.deliveries.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "incident_id", Value: incidentID}},
		options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("find alert notification deliveries: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []notificationDeliveryDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode alert notification deliveries: %w", err)
	}
	items := make([]biz.NotificationDelivery, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) ClaimNotificationEvent(ctx context.Context, owner string, now time.Time, lease time.Duration) (biz.NotificationOutboxEvent, bool, error) {
	filter := bson.D{{Key: "$or", Value: bson.A{
		bson.D{{Key: "status", Value: notificationEventPending}, {Key: "next_attempt_at", Value: bson.D{{Key: "$lte", Value: now}}}},
		bson.D{{Key: "status", Value: notificationEventProcessing}, {Key: "lease_until", Value: bson.D{{Key: "$lte", Value: now}}}},
	}}}
	attempts := bson.D{{Key: "$cond", Value: bson.A{
		bson.D{{Key: "$eq", Value: bson.A{"$status", notificationEventPending}}},
		bson.D{{Key: "$add", Value: bson.A{"$attempts", 1}}}, "$attempts",
	}}}
	update := mongo.Pipeline{bson.D{{Key: "$set", Value: bson.D{
		{Key: "status", Value: notificationEventProcessing}, {Key: "lease_owner", Value: owner},
		{Key: "lease_until", Value: now.Add(lease)}, {Key: "updated_at", Value: now},
		{Key: "attempts", Value: attempts},
	}}}}
	var document notificationEventDocument
	err := r.events.FindOneAndUpdate(ctx, filter, update, options.FindOneAndUpdate().
		SetSort(bson.D{{Key: "next_attempt_at", Value: 1}, {Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).
		SetReturnDocument(options.After)).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.NotificationOutboxEvent{}, false, nil
	}
	if err != nil {
		return biz.NotificationOutboxEvent{}, false, fmt.Errorf("claim alert notification event: %w", err)
	}
	return document.domain(), true, nil
}

func (r *MongoRepository) ListEnabledNotificationChannels(ctx context.Context, organizationID, projectID string) ([]biz.NotificationChannel, error) {
	cursor, err := r.channels.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}, {Key: "enabled", Value: true}},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(biz.MaximumChannelsPerProject))
	if err != nil {
		return nil, fmt.Errorf("find enabled alert notification channels: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []notificationChannelDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode enabled alert notification channels: %w", err)
	}
	items := make([]biz.NotificationChannel, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) GetNotificationDelivery(ctx context.Context, eventID, channelID string) (biz.NotificationDelivery, error) {
	var document notificationDeliveryDocument
	err := r.deliveries.FindOne(ctx, bson.D{{Key: "_id", Value: notificationDeliveryID(eventID, channelID)}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.NotificationDelivery{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.NotificationDelivery{}, fmt.Errorf("find alert notification delivery: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) SaveNotificationDelivery(ctx context.Context, item biz.NotificationDelivery, owner string, now time.Time) error {
	return r.transaction(ctx, func(tx context.Context) error {
		count, err := r.events.CountDocuments(tx, bson.D{{Key: "_id", Value: item.EventID},
			{Key: "status", Value: notificationEventProcessing}, {Key: "lease_owner", Value: owner},
			{Key: "lease_until", Value: bson.D{{Key: "$gt", Value: now}}}}, options.Count().SetLimit(1))
		if err != nil {
			return fmt.Errorf("verify alert notification lease: %w", err)
		}
		if count != 1 {
			return biz.ErrConflict
		}
		if _, err := r.deliveries.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID}}, notificationDeliveryDocumentFromDomain(item), options.Replace().SetUpsert(true)); err != nil {
			return fmt.Errorf("save alert notification delivery: %w", err)
		}
		return nil
	})
}

func (r *MongoRepository) FinishNotificationEvent(ctx context.Context, eventID, owner string, now time.Time, dead bool) error {
	status := notificationEventCompleted
	if dead {
		status = notificationEventDead
	}
	result, err := r.events.UpdateOne(ctx, bson.D{{Key: "_id", Value: eventID}, {Key: "status", Value: notificationEventProcessing}, {Key: "lease_owner", Value: owner},
		{Key: "lease_until", Value: bson.D{{Key: "$gt", Value: now}}}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "status", Value: status}, {Key: "updated_at", Value: now}, {Key: "completed_at", Value: now}}},
			{Key: "$unset", Value: bson.D{{Key: "lease_owner", Value: ""}, {Key: "lease_until", Value: ""}}}})
	if err != nil {
		return fmt.Errorf("finish alert notification event: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.ErrConflict
	}
	return nil
}

func (r *MongoRepository) RetryNotificationEvent(ctx context.Context, eventID, owner string, now, next time.Time) error {
	result, err := r.events.UpdateOne(ctx, bson.D{{Key: "_id", Value: eventID}, {Key: "status", Value: notificationEventProcessing}, {Key: "lease_owner", Value: owner},
		{Key: "lease_until", Value: bson.D{{Key: "$gt", Value: now}}}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "status", Value: notificationEventPending}, {Key: "next_attempt_at", Value: next}, {Key: "updated_at", Value: now}}},
			{Key: "$unset", Value: bson.D{{Key: "lease_owner", Value: ""}, {Key: "lease_until", Value: ""}}}})
	if err != nil {
		return fmt.Errorf("retry alert notification event: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.ErrConflict
	}
	return nil
}

func notificationDeliveryID(eventID, channelID string) string { return eventID + ":" + channelID }
