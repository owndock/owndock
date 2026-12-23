package biz

import (
	"context"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type channelRepositoryStub struct {
	channel NotificationChannel
	event   sharedaudit.Event
}

func (r *channelRepositoryStub) CreateChannel(_ context.Context, item NotificationChannel, event sharedaudit.Event) (NotificationChannel, error) {
	r.channel, r.event = item, event
	return item, nil
}

func (r *channelRepositoryStub) SaveChannel(_ context.Context, item NotificationChannel, expected uint64, event sharedaudit.Event) (NotificationChannel, error) {
	if r.channel.Version != expected {
		return NotificationChannel{}, ErrConflict
	}
	r.channel, r.event = item, event
	return item, nil
}

func (r *channelRepositoryStub) ListChannels(context.Context, string, string) ([]NotificationChannel, error) {
	return []NotificationChannel{r.channel}, nil
}

func (r *channelRepositoryStub) GetChannel(_ context.Context, organizationID, projectID, channelID string) (NotificationChannel, error) {
	if r.channel.OrganizationID != organizationID || r.channel.ProjectID != projectID || r.channel.ID != channelID {
		return NotificationChannel{}, ErrNotFound
	}
	return r.channel, nil
}

func (r *channelRepositoryStub) ListDeliveries(context.Context, string, string, int) ([]NotificationDelivery, error) {
	return nil, nil
}

type channelVerifierStub struct {
	err   error
	calls int
}

func (v *channelVerifierStub) Verify(context.Context, NotificationChannel) (string, error) {
	v.calls++
	return "verified-binding", v.err
}

func TestNotificationChannelRequiresCurrentVerificationToSubscribe(t *testing.T) {
	channel := NotificationChannel{Enabled: true, Events: []NotificationEventKind{NotificationEventOpened}}
	if channel.Subscribes(NotificationEventOpened) {
		t.Fatal("unverified channel subscribed to incident delivery")
	}
	now := time.Now()
	channel.VerifiedAt, channel.VerificationBinding = &now, "binding"
	if !channel.Subscribes(NotificationEventOpened) {
		t.Fatal("verified enabled channel did not subscribe")
	}
}

func TestNotificationChannelValidatesProviderSpecificSecrets(t *testing.T) {
	base := NotificationChannelInput{
		Name: "Primary", Enabled: false, Events: []NotificationEventKind{NotificationEventOpened},
		EndpointRef: "secret://primary",
	}
	webhook := base
	webhook.Kind, webhook.SigningSecretRef = ChannelKindWebhook, "secret://primary"
	if err := webhook.Validate(); err != nil {
		t.Fatalf("signed Webhook rejected: %v", err)
	}
	slack := base
	slack.Kind = ChannelKindSlack
	if err := slack.Validate(); err != nil {
		t.Fatalf("Slack channel rejected: %v", err)
	}
	slack.SigningSecretRef = "secret://unused"
	if err := slack.Validate(); err != ErrInvalidNotification {
		t.Fatalf("Slack signing secret error = %v, want %v", err, ErrInvalidNotification)
	}
	email := base
	email.Kind = ChannelKindEmail
	if err := email.Validate(); err != nil {
		t.Fatalf("email channel rejected: %v", err)
	}
	email.SigningSecretRef = "secret://unused"
	if err := email.Validate(); err != ErrInvalidNotification {
		t.Fatalf("email signing secret error = %v, want %v", err, ErrInvalidNotification)
	}
	pagerDuty := base
	pagerDuty.Kind = ChannelKindPagerDuty
	if err := pagerDuty.Validate(); err != nil {
		t.Fatalf("PagerDuty channel rejected: %v", err)
	}
	pagerDuty.SigningSecretRef = "secret://unused"
	if err := pagerDuty.Validate(); err != ErrInvalidNotification {
		t.Fatalf("PagerDuty signing secret error = %v, want %v", err, ErrInvalidNotification)
	}
	teams := base
	teams.Kind = ChannelKindTeams
	if err := teams.Validate(); err != nil {
		t.Fatalf("Microsoft Teams channel rejected: %v", err)
	}
	teams.SigningSecretRef = "secret://unused"
	if err := teams.Validate(); err != ErrInvalidNotification {
		t.Fatalf("Microsoft Teams signing secret error = %v, want %v", err, ErrInvalidNotification)
	}
}

func TestNotificationChannelVerificationIsAuditedAndConfigurationBound(t *testing.T) {
	now := time.Date(2026, 10, 2, 16, 0, 0, 0, time.UTC)
	repository := &channelRepositoryStub{channel: NotificationChannel{
		ID: "channel-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "Primary",
		Kind: ChannelKindWebhook, Enabled: true, Events: []NotificationEventKind{NotificationEventOpened},
		EndpointRef: "secret://primary", SigningSecretRef: "secret://primary", Version: 1,
	}}
	verifier := &channelVerifierStub{}
	sequence := 0
	useCase := NewNotificationUseCase(repository, func() (string, error) {
		sequence++
		return "audit-" + string(rune('0'+sequence)), nil
	}, func() time.Time { return now }).WithVerifier(verifier)
	principal := security.Principal{UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleMaintainer}

	verified, err := useCase.VerifyChannel(t.Context(), principal, "project-1", "channel-1", 1, "request-1")
	if err != nil || verifier.calls != 1 || verified.VerifiedAt == nil || verified.VerifiedBy != "user-1" ||
		verified.VerificationBinding != "verified-binding" ||
		verified.Version != 2 || repository.event.Action != "alert_notification_channel.verified" {
		t.Fatalf("verified=%+v calls=%d event=%+v err=%v", verified, verifier.calls, repository.event, err)
	}

	preserved, err := useCase.UpdateChannel(t.Context(), principal, "project-1", "channel-1", 2, NotificationChannelInput{
		Name: "Renamed", Kind: ChannelKindWebhook, Enabled: true, Events: []NotificationEventKind{NotificationEventOpened},
	}, "request-2")
	if err != nil || preserved.VerifiedAt == nil {
		t.Fatalf("non-endpoint update invalidated verification: %+v, %v", preserved, err)
	}

	if _, err := useCase.UpdateChannel(t.Context(), principal, "project-1", "channel-1", 3, NotificationChannelInput{
		Name: "Renamed", Kind: ChannelKindWebhook, Enabled: true, Events: []NotificationEventKind{NotificationEventOpened},
		EndpointRef: "secret://replacement",
	}, "request-3"); err != ErrInvalidNotification {
		t.Fatalf("enabled endpoint change error = %v, want %v", err, ErrInvalidNotification)
	}

	invalidated, err := useCase.UpdateChannel(t.Context(), principal, "project-1", "channel-1", 3, NotificationChannelInput{
		Name: "Renamed", Kind: ChannelKindWebhook, Enabled: false, Events: []NotificationEventKind{NotificationEventOpened},
		EndpointRef: "secret://replacement",
	}, "request-4")
	if err != nil || invalidated.VerifiedAt != nil || invalidated.VerifiedBy != "" || invalidated.VerificationBinding != "" {
		t.Fatalf("endpoint update retained verification: %+v, %v", invalidated, err)
	}
}
