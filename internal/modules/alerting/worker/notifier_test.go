package worker

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
)

type notificationRepositoryStub struct {
	event      alertbiz.NotificationOutboxEvent
	claimed    bool
	channels   []alertbiz.NotificationChannel
	deliveries map[string]alertbiz.NotificationDelivery
	retriedAt  time.Time
	finished   bool
	dead       bool
}

func (r *notificationRepositoryStub) ClaimNotificationEvent(_ context.Context, owner string, now time.Time, lease time.Duration) (alertbiz.NotificationOutboxEvent, bool, error) {
	if r.claimed {
		return alertbiz.NotificationOutboxEvent{}, false, nil
	}
	r.claimed = true
	r.event.Attempts++
	r.event.LeaseOwner, r.event.LeaseUntil = owner, now.Add(lease)
	return r.event, true, nil
}
func (r *notificationRepositoryStub) ListEnabledNotificationChannels(context.Context, string, string) ([]alertbiz.NotificationChannel, error) {
	return r.channels, nil
}
func (r *notificationRepositoryStub) GetNotificationDelivery(_ context.Context, eventID, channelID string) (alertbiz.NotificationDelivery, error) {
	item, ok := r.deliveries[eventID+":"+channelID]
	if !ok {
		return alertbiz.NotificationDelivery{}, alertbiz.ErrNotFound
	}
	return item, nil
}
func (r *notificationRepositoryStub) SaveNotificationDelivery(_ context.Context, item alertbiz.NotificationDelivery, owner string, now time.Time) error {
	if r.event.LeaseOwner != owner || !r.event.LeaseUntil.After(now) {
		return alertbiz.ErrConflict
	}
	r.deliveries[item.ID] = item
	return nil
}
func (r *notificationRepositoryStub) FinishNotificationEvent(_ context.Context, _ string, _ string, _ time.Time, dead bool) error {
	r.finished, r.dead = true, dead
	return nil
}
func (r *notificationRepositoryStub) RetryNotificationEvent(_ context.Context, _ string, _ string, _ time.Time, next time.Time) error {
	r.retriedAt = next
	return nil
}

type notificationSenderStub struct {
	result alertbiz.NotificationSendResult
	calls  int
	onSend func()
}

func (s *notificationSenderStub) Send(context.Context, alertbiz.NotificationMessage) alertbiz.NotificationSendResult {
	s.calls++
	if s.onSend != nil {
		s.onSend()
	}
	return s.result
}

func TestNotifierPersistsSuccessfulDeliveryAndFinishesEvent(t *testing.T) {
	now := time.Date(2026, 10, 2, 15, 0, 0, 0, time.UTC)
	repository := &notificationRepositoryStub{
		event:      alertbiz.NotificationOutboxEvent{ID: "event-1", OrganizationID: "org-1", ProjectID: "project-1", IncidentID: "incident-1", Event: alertbiz.NotificationEventOpened},
		channels:   []alertbiz.NotificationChannel{{ID: "channel-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "Primary", Kind: alertbiz.ChannelKindWebhook, Enabled: true, VerifiedAt: &now, VerificationBinding: "binding", Events: []alertbiz.NotificationEventKind{alertbiz.NotificationEventOpened}, EndpointRef: "secret://hook"}},
		deliveries: map[string]alertbiz.NotificationDelivery{},
	}
	incidents := &evaluatorRepository{incident: &alertbiz.Incident{ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", Status: alertbiz.IncidentOpen}}
	sender := &notificationSenderStub{result: alertbiz.NotificationSendResult{HTTPStatus: 204}}
	notifier, err := NewNotifier(repository, incidents, sender, "server-1", 30*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	processed, err := notifier.ProcessOne(t.Context())
	delivery := repository.deliveries["event-1:channel-1"]
	if err != nil || !processed || !repository.finished || repository.dead || sender.calls != 1 ||
		delivery.Status != alertbiz.DeliveryDelivered || delivery.HTTPStatus != 204 || delivery.Attempts != 1 {
		t.Fatalf("processed=%t finished=%t dead=%t calls=%d delivery=%+v err=%v", processed, repository.finished, repository.dead, sender.calls, delivery, err)
	}
}

func TestNotifierRetriesTransientFailureAndSkipsDeliveredChannels(t *testing.T) {
	now := time.Date(2026, 10, 2, 15, 0, 0, 0, time.UTC)
	repository := &notificationRepositoryStub{
		event: alertbiz.NotificationOutboxEvent{ID: "event-1", OrganizationID: "org-1", ProjectID: "project-1", IncidentID: "incident-1", Event: alertbiz.NotificationEventRecovered},
		channels: []alertbiz.NotificationChannel{
			{ID: "channel-ok", Enabled: true, VerifiedAt: &now, VerificationBinding: "binding", Events: []alertbiz.NotificationEventKind{alertbiz.NotificationEventRecovered}},
			{ID: "channel-retry", Enabled: true, VerifiedAt: &now, VerificationBinding: "binding", Events: []alertbiz.NotificationEventKind{alertbiz.NotificationEventRecovered}},
		},
		deliveries: map[string]alertbiz.NotificationDelivery{"event-1:channel-ok": {ID: "event-1:channel-ok", Status: alertbiz.DeliveryDelivered}},
	}
	incidents := &evaluatorRepository{incident: &alertbiz.Incident{ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", Status: alertbiz.IncidentResolved}}
	sender := &notificationSenderStub{result: alertbiz.NotificationSendResult{HTTPStatus: 503, ErrorCode: "endpoint_rejected", Retryable: true}}
	notifier, _ := NewNotifier(repository, incidents, sender, "server-1", 30*time.Second, func() time.Time { return now })
	if _, err := notifier.ProcessOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sender.calls != 1 || repository.retriedAt.Sub(now) != time.Minute || repository.finished {
		t.Fatalf("calls=%d retry=%s finished=%t", sender.calls, repository.retriedAt, repository.finished)
	}
}

func TestNotifierRejectsDeliveryWriteAfterLeaseTakeover(t *testing.T) {
	now := time.Date(2026, 10, 3, 5, 0, 0, 0, time.UTC)
	repository := &notificationRepositoryStub{
		event: alertbiz.NotificationOutboxEvent{ID: "event-fence", OrganizationID: "org-1", ProjectID: "project-1", IncidentID: "incident-1", Event: alertbiz.NotificationEventOpened},
		channels: []alertbiz.NotificationChannel{{ID: "channel-1", Enabled: true, VerifiedAt: &now, VerificationBinding: "binding",
			Events: []alertbiz.NotificationEventKind{alertbiz.NotificationEventOpened}}},
		deliveries: map[string]alertbiz.NotificationDelivery{},
	}
	incidents := &evaluatorRepository{incident: &alertbiz.Incident{ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", Status: alertbiz.IncidentOpen}}
	sender := &notificationSenderStub{result: alertbiz.NotificationSendResult{HTTPStatus: http.StatusNoContent}}
	sender.onSend = func() {
		repository.event.LeaseOwner = "server-new"
		repository.event.LeaseUntil = now.Add(time.Minute)
	}
	notifier, err := NewNotifier(repository, incidents, sender, "server-old", 30*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	processed, err := notifier.ProcessOne(t.Context())
	if !processed || !errors.Is(err, alertbiz.ErrConflict) || len(repository.deliveries) != 0 || repository.finished {
		t.Fatalf("stale notifier result processed=%t err=%v deliveries=%v finished=%t", processed, err, repository.deliveries, repository.finished)
	}
}
