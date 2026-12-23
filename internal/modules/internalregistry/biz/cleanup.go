package biz

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

var ErrTagUnavailable = errors.New("registry tag operation unavailable")

type CleanupRequest struct {
	Keep     int
	Days     int
	EventIDs []string
}
type CleanupItem struct {
	EventID    string
	Repository string
	Tag        string
	Digest     string
	PushedAt   time.Time
	Status     string
}
type TagStore interface {
	Referenced(context.Context, string, string, string) (bool, error)
	MarkRemoved(context.Context, ImageCandidate) error
}
type TagClient interface {
	Remove(context.Context, string, ImageCandidate, TokenAuthorization) error
}

func validRetention(keep, days int) bool {
	return keep >= 1 && keep <= 100 && days >= 0 && days <= 3650
}

// Cleanup only considers the latest push of each distinct tag. A non-empty
// selection is validated in full against a fresh plan before any writes.
func (u *UseCase) Cleanup(ctx context.Context, p security.Principal, project string, request CleanupRequest, requestID string, client TagClient) ([]CleanupItem, error) {
	if err := p.Require(security.PermissionRegistryWrite); err != nil {
		return nil, err
	}
	if !u.config.Enabled {
		return nil, ErrDisabled
	}
	if !repositoryComponent.MatchString(project) || !validRetention(request.Keep, request.Days) || len(request.EventIDs) > 20 {
		return nil, ErrInvalidRequest
	}
	selected := map[string]bool{}
	for _, id := range request.EventIDs {
		if !validEventIdentifier(id) || selected[id] {
			return nil, ErrInvalidRequest
		}
		selected[id] = true
	}
	images, err := u.repository.ListImageCandidates(ctx, project, 100)
	if err != nil {
		return nil, err
	}
	store, ok := u.repository.(TagStore)
	origin, _ := url.Parse(u.config.PublicURL)
	seen := map[string]bool{}
	counts := map[string]int{}
	plan := []CleanupItem{}
	targets := []ImageCandidate{}
	cutoff := u.now().AddDate(0, 0, -request.Days)
	for _, v := range images {
		owner, valid := projectFromRepository(v.Repository)
		if !valid || owner != project || v.ProjectID != project || v.OrganizationID != p.OrganizationID || v.Tag == "" || !validTag(v.Tag) || !validManifestDigest(v.Digest) {
			continue
		}
		key := v.Repository + ":" + v.Tag
		if seen[key] {
			continue
		}
		seen[key] = true
		if v.TagRemoved {
			continue
		}
		counts[v.Repository]++
		status := "eligible"
		switch strings.ToLower(v.Tag) {
		case "latest", "stable", "prod", "production":
			status = "protected"
		}
		switch {
		case v.ArtifactID != "":
			status = "referenced"
		case status == "protected":
		case counts[v.Repository] <= request.Keep:
			status = "retained"
		case !v.PushedAt.Before(cutoff):
			status = "recent"
		default:
			if !ok {
				return nil, ErrTagUnavailable
			}
			used, e := store.Referenced(ctx, project, v.Repository, origin.Host+"/"+v.Repository+"@"+v.Digest)
			if e != nil {
				return nil, e
			}
			if used {
				status = "referenced"
			}
		}
		if selected[v.EventID] {
			if status != "eligible" {
				return nil, ErrInvalidRequest
			}
			targets = append(targets, v)
		}
		if len(selected) == 0 || selected[v.EventID] {
			plan = append(plan, CleanupItem{v.EventID, v.Repository, v.Tag, v.Digest, v.PushedAt, status})
		}
	}
	if len(targets) != len(selected) {
		return nil, ErrInvalidRequest
	}
	for i, v := range targets {
		if err := ctx.Err(); err != nil {
			return plan[:i], err
		}
		record := func(c context.Context, outcome string) error {
			id, e := u.newID()
			if e != nil {
				return e
			}
			return u.audit.Record(c, audit.Event{ID: id, OrganizationID: p.OrganizationID, ProjectID: project, ActorID: p.UserID, Action: "internal_registry.tag.delete." + outcome, ResourceType: "registry_event", ResourceID: v.EventID, RequestID: requestID, CreatedAt: u.now().UTC()})
		}
		if err := record(ctx, "requested"); err != nil {
			return plan[:i], err
		}
		now := u.now().UTC()
		auth := TokenAuthorization{Subject: "owndock-cleanup", Audience: u.config.Service, Issuer: u.config.Issuer, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Access: []Access{{Type: "repository", Name: v.Repository, Actions: []string{"pull", "delete"}}}}
		status := "failed"
		if client != nil && client.Remove(ctx, u.config.PublicURL, v, auth) == nil {
			status = "deleted"
			if err := store.MarkRemoved(ctx, v); err != nil {
				status = "unrecorded"
			}
		}
		plan[i].Status = status
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		err = record(auditCtx, status)
		cancel()
		if err != nil {
			return plan[:i+1], err
		}
	}
	return plan, nil
}
