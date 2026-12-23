package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
)

const maximumNotificationAttempts = 8

type NotificationRepository interface {
	ClaimNotificationEvent(context.Context, string, time.Time, time.Duration) (alertbiz.NotificationOutboxEvent, bool, error)
	ListEnabledNotificationChannels(context.Context, string, string) ([]alertbiz.NotificationChannel, error)
	GetNotificationDelivery(context.Context, string, string) (alertbiz.NotificationDelivery, error)
	SaveNotificationDelivery(context.Context, alertbiz.NotificationDelivery, string, time.Time) error
	FinishNotificationEvent(context.Context, string, string, time.Time, bool) error
	RetryNotificationEvent(context.Context, string, string, time.Time, time.Time) error
}

type Notifier struct {
	repository NotificationRepository
	incidents  alertbiz.Repository
	sender     alertbiz.NotificationSender
	owner      string
	lease      time.Duration
	now        func() time.Time
}

func NewNotifier(repository NotificationRepository, incidents alertbiz.Repository, sender alertbiz.NotificationSender, owner string, lease time.Duration, now func() time.Time) (*Notifier, error) {
	if repository == nil || incidents == nil || sender == nil || owner == "" || lease < 10*time.Second || lease > 5*time.Minute {
		return nil, errors.New("alert notifier is unavailable")
	}
	if now == nil {
		now = time.Now
	}
	return &Notifier{repository: repository, incidents: incidents, sender: sender, owner: owner, lease: lease, now: now}, nil
}

func (n *Notifier) ProcessOne(ctx context.Context) (bool, error) {
	now := n.now().UTC()
	event, claimed, err := n.repository.ClaimNotificationEvent(ctx, n.owner, now, n.lease)
	if err != nil || !claimed {
		return claimed, err
	}
	incident, err := n.incidents.GetIncident(ctx, event.OrganizationID, event.IncidentID)
	if err != nil {
		if errors.Is(err, alertbiz.ErrNotFound) {
			return true, n.repository.FinishNotificationEvent(ctx, event.ID, n.owner, now, true)
		}
		return true, fmt.Errorf("load alert notification incident: %w", err)
	}
	channels, err := n.repository.ListEnabledNotificationChannels(ctx, event.OrganizationID, event.ProjectID)
	if err != nil {
		return true, err
	}
	retry := false
	for _, channel := range channels {
		if !channel.Subscribes(event.Event) {
			continue
		}
		delivery, getErr := n.repository.GetNotificationDelivery(ctx, event.ID, channel.ID)
		if getErr != nil && !errors.Is(getErr, alertbiz.ErrNotFound) {
			return true, getErr
		}
		if delivery.Status == alertbiz.DeliveryDelivered ||
			(delivery.Status == alertbiz.DeliveryFailed && delivery.ErrorCode == "endpoint_rejected" && delivery.HTTPStatus >= 400 && delivery.HTTPStatus < 500 && delivery.HTTPStatus != 429) ||
			(delivery.Status == alertbiz.DeliveryFailed && (delivery.ErrorCode == "invalid_endpoint" || delivery.ErrorCode == "invalid_payload")) {
			continue
		}
		if errors.Is(getErr, alertbiz.ErrNotFound) {
			delivery = alertbiz.NotificationDelivery{
				ID: event.ID + ":" + channel.ID, OrganizationID: event.OrganizationID,
				ProjectID: event.ProjectID, IncidentID: event.IncidentID, EventID: event.ID,
				Event: event.Event, ChannelID: channel.ID, ChannelName: channel.Name,
				Status: alertbiz.DeliveryPending, CreatedAt: now, UpdatedAt: now,
			}
		}
		result := n.sender.Send(ctx, alertbiz.NotificationMessage{EventID: event.ID, Event: event.Event, Channel: channel, Incident: incident})
		delivery.Attempts++
		delivery.LastAttemptAt, delivery.HTTPStatus, delivery.ErrorCode, delivery.UpdatedAt = &now, result.HTTPStatus, result.ErrorCode, now
		delivery.RetryScheduled = result.Retryable && event.Attempts < maximumNotificationAttempts
		if result.ErrorCode == "" {
			delivery.Status, delivery.DeliveredAt = alertbiz.DeliveryDelivered, &now
			delivery.RetryScheduled = false
		} else {
			delivery.Status = alertbiz.DeliveryFailed
			if result.Retryable {
				retry = true
			}
		}
		if err := n.repository.SaveNotificationDelivery(ctx, delivery, n.owner, now); err != nil {
			return true, err
		}
	}
	if retry && event.Attempts < maximumNotificationAttempts {
		next := now.Add(notificationBackoff(event.Attempts))
		return true, n.repository.RetryNotificationEvent(ctx, event.ID, n.owner, now, next)
	}
	return true, n.repository.FinishNotificationEvent(ctx, event.ID, n.owner, now, retry)
}

func notificationBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := time.Minute << min(attempt-1, 6)
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

type NotifierLoop struct {
	notifier         *Notifier
	pollInterval     time.Duration
	operationTimeout time.Duration
	onError          func(error)
}

func NewNotifierLoop(notifier *Notifier, pollInterval, operationTimeout time.Duration, onError func(error)) (*NotifierLoop, error) {
	if notifier == nil || pollInterval < time.Second || pollInterval > time.Minute ||
		operationTimeout < time.Second || operationTimeout > notifier.lease || onError == nil {
		return nil, errors.New("alert notifier loop is invalid")
	}
	return &NotifierLoop{notifier: notifier, pollInterval: pollInterval, operationTimeout: operationTimeout, onError: onError}, nil
}

func (l *NotifierLoop) Run(ctx context.Context) error {
	ticker := time.NewTicker(l.pollInterval)
	defer ticker.Stop()
	for {
		for {
			operationContext, cancel := context.WithTimeout(ctx, l.operationTimeout)
			processed, err := l.notifier.ProcessOne(operationContext)
			cancel()
			if err != nil {
				l.onError(err)
				break
			}
			if !processed {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

var _ interface{ Run(context.Context) error } = (*NotifierLoop)(nil)
