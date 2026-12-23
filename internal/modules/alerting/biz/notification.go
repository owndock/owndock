package biz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/secretref"
	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrInvalidNotification                 = errors.New("alert notification is invalid")
	ErrNotificationVerificationFailed      = errors.New("alert notification endpoint verification failed")
	ErrNotificationVerificationUnavailable = errors.New("alert notification endpoint verification is unavailable")
)

const (
	MaximumChannelsPerProject = 20
	MaximumDeliveryPage       = 100
)

type NotificationEventKind string

const (
	NotificationEventOpened    NotificationEventKind = "opened"
	NotificationEventRecovered NotificationEventKind = "recovered"
)

func (k NotificationEventKind) Valid() bool {
	return k == NotificationEventOpened || k == NotificationEventRecovered
}

type ChannelKind string

const (
	ChannelKindWebhook   ChannelKind = "webhook"
	ChannelKindSlack     ChannelKind = "slack"
	ChannelKindEmail     ChannelKind = "email"
	ChannelKindPagerDuty ChannelKind = "pagerduty"
	ChannelKindTeams     ChannelKind = "teams"
	ChannelKindFeishu    ChannelKind = "feishu"
	ChannelKindDingTalk  ChannelKind = "dingtalk"
	ChannelKindWeCom     ChannelKind = "wecom"
)

func (k ChannelKind) ChatRobot() bool {
	return k == ChannelKindFeishu || k == ChannelKindDingTalk || k == ChannelKindWeCom
}

func (k ChannelKind) Valid() bool {
	return k == ChannelKindWebhook || k == ChannelKindSlack || k == ChannelKindEmail ||
		k == ChannelKindPagerDuty || k == ChannelKindTeams || k.ChatRobot()
}

type NotificationChannel struct {
	ID                  string
	OrganizationID      string
	ProjectID           string
	Name                string
	Kind                ChannelKind
	Enabled             bool
	Events              []NotificationEventKind
	EndpointRef         string
	SigningSecretRef    string
	VerifiedAt          *time.Time
	VerifiedBy          string
	VerificationBinding string
	Version             uint64
	CreatedBy           string
	UpdatedBy           string
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type NotificationChannelInput struct {
	Name               string
	Kind               ChannelKind
	Enabled            bool
	Events             []NotificationEventKind
	EndpointRef        string
	SigningSecretRef   string
	ClearSigningSecret bool
}

func (i NotificationChannelInput) Validate() error {
	if name := strings.TrimSpace(i.Name); name == "" || len(name) > 120 || !i.Kind.Valid() ||
		len(i.Events) < 1 || len(i.Events) > 2 {
		return ErrInvalidNotification
	}
	if _, err := secretref.Alias(i.EndpointRef); err != nil {
		return ErrInvalidNotification
	}
	if i.ClearSigningSecret && i.SigningSecretRef != "" {
		return ErrInvalidNotification
	}
	if i.SigningSecretRef != "" {
		if _, err := secretref.Alias(i.SigningSecretRef); err != nil {
			return ErrInvalidNotification
		}
	}
	// Provider-native channels do not consume OwnDock's Webhook HMAC header. Accepting
	// another secret reference would create a misleading control that can never
	// be enforced.
	if i.Kind != ChannelKindWebhook && i.SigningSecretRef != "" {
		return ErrInvalidNotification
	}
	seen := make(map[NotificationEventKind]struct{}, len(i.Events))
	for _, event := range i.Events {
		if !event.Valid() {
			return ErrInvalidNotification
		}
		if _, duplicate := seen[event]; duplicate {
			return ErrInvalidNotification
		}
		seen[event] = struct{}{}
	}
	return nil
}

func (c NotificationChannel) Subscribes(event NotificationEventKind) bool {
	return c.Enabled && c.VerifiedAt != nil && c.VerificationBinding != "" && slices.Contains(c.Events, event)
}

type DeliveryStatus string

const (
	DeliveryPending   DeliveryStatus = "pending"
	DeliveryDelivered DeliveryStatus = "delivered"
	DeliveryFailed    DeliveryStatus = "failed"
)

type NotificationDelivery struct {
	ID             string
	OrganizationID string
	ProjectID      string
	IncidentID     string
	EventID        string
	Event          NotificationEventKind
	ChannelID      string
	ChannelName    string
	Status         DeliveryStatus
	Attempts       int
	HTTPStatus     int
	ErrorCode      string
	RetryScheduled bool
	LastAttemptAt  *time.Time
	DeliveredAt    *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type NotificationOutboxEvent struct {
	ID             string
	OrganizationID string
	ProjectID      string
	IncidentID     string
	Event          NotificationEventKind
	Attempts       int
	LeaseOwner     string
	LeaseUntil     time.Time
	CreatedAt      time.Time
}

type NotificationMessage struct {
	EventID  string
	Event    NotificationEventKind
	Channel  NotificationChannel
	Incident Incident
}

type NotificationSendResult struct {
	HTTPStatus int
	ErrorCode  string
	Retryable  bool
}

type NotificationSender interface {
	Send(context.Context, NotificationMessage) NotificationSendResult
}

type NotificationChannelVerifier interface {
	Verify(context.Context, NotificationChannel) (string, error)
}

type ChannelRepository interface {
	CreateChannel(context.Context, NotificationChannel, sharedaudit.Event) (NotificationChannel, error)
	SaveChannel(context.Context, NotificationChannel, uint64, sharedaudit.Event) (NotificationChannel, error)
	ListChannels(context.Context, string, string) ([]NotificationChannel, error)
	GetChannel(context.Context, string, string, string) (NotificationChannel, error)
	ListDeliveries(context.Context, string, string, int) ([]NotificationDelivery, error)
}

type NotificationUseCase struct {
	repository ChannelRepository
	verifier   NotificationChannelVerifier
	newID      IDGenerator
	now        func() time.Time
}

func (u *NotificationUseCase) WithVerifier(verifier NotificationChannelVerifier) *NotificationUseCase {
	if u != nil {
		u.verifier = verifier
	}
	return u
}

func NewNotificationUseCase(repository ChannelRepository, newID IDGenerator, now func() time.Time) *NotificationUseCase {
	if now == nil {
		now = time.Now
	}
	return &NotificationUseCase{repository: repository, newID: newID, now: now}
}

func (u *NotificationUseCase) ready() bool {
	return u != nil && u.repository != nil && u.newID != nil && u.now != nil
}

func (u *NotificationUseCase) CreateChannel(ctx context.Context, principal security.Principal, projectID string, input NotificationChannelInput, requestID string) (NotificationChannel, error) {
	if err := principal.Require(security.PermissionAlertNotificationManage); err != nil {
		return NotificationChannel{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || input.Enabled || input.ClearSigningSecret || input.Validate() != nil {
		return NotificationChannel{}, ErrInvalidNotification
	}
	channelID, err := u.newID()
	if err != nil {
		return NotificationChannel{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return NotificationChannel{}, err
	}
	now := u.now().UTC()
	channel := NotificationChannel{
		ID: channelID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		Name: strings.TrimSpace(input.Name), Kind: input.Kind, Enabled: input.Enabled,
		Events: append([]NotificationEventKind(nil), input.Events...), EndpointRef: input.EndpointRef,
		SigningSecretRef: input.SigningSecretRef, Version: 1, CreatedBy: principal.UserID,
		UpdatedBy: principal.UserID, CreatedAt: now, UpdatedAt: now,
	}
	return u.repository.CreateChannel(ctx, channel, sharedaudit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_notification_channel.created",
		ResourceType: "alert_notification_channel", ResourceID: channelID,
		RequestID: requestID, CreatedAt: now,
	})
}

func (u *NotificationUseCase) UpdateChannel(ctx context.Context, principal security.Principal, projectID, channelID string, expectedVersion uint64, input NotificationChannelInput, requestID string) (NotificationChannel, error) {
	if err := principal.Require(security.PermissionAlertNotificationManage); err != nil {
		return NotificationChannel{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || strings.TrimSpace(channelID) == "" || expectedVersion == 0 {
		return NotificationChannel{}, ErrInvalidNotification
	}
	current, err := u.repository.GetChannel(ctx, principal.OrganizationID, projectID, channelID)
	if err != nil {
		return NotificationChannel{}, err
	}
	if current.Version != expectedVersion {
		return NotificationChannel{}, ErrConflict
	}
	if input.EndpointRef == "" {
		input.EndpointRef = current.EndpointRef
	}
	if input.ClearSigningSecret {
		input.SigningSecretRef = ""
	} else if input.SigningSecretRef == "" {
		input.SigningSecretRef = current.SigningSecretRef
	}
	if input.Validate() != nil {
		return NotificationChannel{}, ErrInvalidNotification
	}
	auditID, err := u.newID()
	if err != nil {
		return NotificationChannel{}, err
	}
	now := u.now().UTC()
	verificationChanged := current.Kind != input.Kind || current.EndpointRef != input.EndpointRef ||
		current.SigningSecretRef != input.SigningSecretRef
	if input.Enabled && (verificationChanged || current.VerifiedAt == nil || current.VerificationBinding == "") {
		return NotificationChannel{}, ErrInvalidNotification
	}
	current.Name, current.Kind, current.Enabled = strings.TrimSpace(input.Name), input.Kind, input.Enabled
	current.Events = append([]NotificationEventKind(nil), input.Events...)
	current.EndpointRef, current.SigningSecretRef = input.EndpointRef, input.SigningSecretRef
	if verificationChanged {
		current.VerifiedAt, current.VerifiedBy, current.VerificationBinding = nil, "", ""
	}
	current.Version++
	current.UpdatedBy, current.UpdatedAt = principal.UserID, now
	return u.repository.SaveChannel(ctx, current, expectedVersion, sharedaudit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_notification_channel.updated",
		ResourceType: "alert_notification_channel", ResourceID: channelID,
		RequestID: requestID, CreatedAt: now,
	})
}

func (u *NotificationUseCase) VerifyChannel(ctx context.Context, principal security.Principal, projectID, channelID string, expectedVersion uint64, requestID string) (NotificationChannel, error) {
	if err := principal.Require(security.PermissionAlertNotificationManage); err != nil {
		return NotificationChannel{}, err
	}
	if !u.ready() || u.verifier == nil || strings.TrimSpace(projectID) == "" ||
		strings.TrimSpace(channelID) == "" || expectedVersion == 0 {
		return NotificationChannel{}, ErrInvalidNotification
	}
	current, err := u.repository.GetChannel(ctx, principal.OrganizationID, projectID, channelID)
	if err != nil {
		return NotificationChannel{}, err
	}
	if current.Version != expectedVersion {
		return NotificationChannel{}, ErrConflict
	}
	binding, err := u.verifier.Verify(ctx, current)
	if err != nil {
		return NotificationChannel{}, err
	}
	if strings.TrimSpace(binding) == "" {
		return NotificationChannel{}, ErrNotificationVerificationUnavailable
	}
	auditID, err := u.newID()
	if err != nil {
		return NotificationChannel{}, err
	}
	now := u.now().UTC()
	current.VerifiedAt, current.VerifiedBy, current.VerificationBinding = &now, principal.UserID, binding
	current.Version++
	current.UpdatedBy, current.UpdatedAt = principal.UserID, now
	return u.repository.SaveChannel(ctx, current, expectedVersion, sharedaudit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_notification_channel.verified",
		ResourceType: "alert_notification_channel", ResourceID: channelID,
		RequestID: requestID, CreatedAt: now,
	})
}

func (u *NotificationUseCase) ListChannels(ctx context.Context, principal security.Principal, projectID string) ([]NotificationChannel, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return nil, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" {
		return nil, ErrInvalidNotification
	}
	return u.repository.ListChannels(ctx, principal.OrganizationID, projectID)
}

func (u *NotificationUseCase) ListDeliveries(ctx context.Context, principal security.Principal, incident Incident, limit int) ([]NotificationDelivery, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return nil, err
	}
	if !u.ready() || incident.OrganizationID != principal.OrganizationID || limit < 1 || limit > MaximumDeliveryPage {
		return nil, ErrInvalidNotification
	}
	return u.repository.ListDeliveries(ctx, principal.OrganizationID, incident.ID, limit)
}
