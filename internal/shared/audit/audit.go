package audit

import (
	"context"
	"time"
)

type Event struct {
	ID             string
	OrganizationID string
	ProjectID      string
	ActorID        string
	Action         string
	ResourceType   string
	ResourceID     string
	RequestID      string
	CreatedAt      time.Time
}

type Recorder interface {
	Record(context.Context, Event) error
}

type Cursor struct {
	CreatedAt time.Time
	ID        string
}

type Filter struct {
	ProjectID    string
	ActorID      string
	Action       string
	ResourceType string
	ResourceID   string
	RequestID    string
	From         *time.Time
	To           *time.Time
	Before       *Cursor
	Limit        int64
}

type Reader interface {
	List(context.Context, string, Filter) ([]Event, error)
}
