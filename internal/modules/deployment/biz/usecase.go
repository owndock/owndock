package biz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/owndock/owndock/internal/shared/rollout"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type IDGenerator func() (string, error)

type Clock func() time.Time

type UseCase struct {
	repo                Repository
	formalReferences    FormalReferenceLookup
	automaticReferences AutomaticReferenceLookup
	transaction         transaction.Manager
	audit               sharedaudit.Recorder
	admission           AdmissionEvaluator
	resourceFence       ProductResourceAdmissionFence
	newID               IDGenerator
	now                 Clock
}

func (u *UseCase) WithAdmissionEvaluator(evaluator AdmissionEvaluator) *UseCase {
	u.admission = evaluator
	return u
}

type FormalReferenceLookup interface {
	ValidateProject(context.Context, string, string) error
	Validate(context.Context, string, string, string, string, string) error
}

type ProductResourceAdmissionFence interface {
	FenceProductResourceAdmission(context.Context, string, string, string) (bool, error)
}

type AutomaticReferenceLookup interface {
	ValidateProject(context.Context, string, string) error
	ValidateAutomatic(context.Context, string, string, string, string, string) error
}

func (u *UseCase) WithFormalReferences(references FormalReferenceLookup) *UseCase {
	u.formalReferences = references
	if fence, ok := references.(ProductResourceAdmissionFence); ok {
		u.resourceFence = fence
	}
	return u
}

func (u *UseCase) WithAutomaticReferences(references AutomaticReferenceLookup) *UseCase {
	u.automaticReferences = references
	if fence, ok := references.(ProductResourceAdmissionFence); ok {
		u.resourceFence = fence
	}
	return u
}

func (u *UseCase) WithFormalSecurity(manager transaction.Manager, recorder sharedaudit.Recorder) *UseCase {
	u.transaction, u.audit = manager, recorder
	return u
}

func NewUseCase(
	repo Repository,
	newID IDGenerator,
	now Clock,
) *UseCase {
	return &UseCase{
		repo: repo, newID: newID, now: now,
	}
}

// CreateFormal persists a product deployment with immutable release and target
// references. The repository enforces idempotency uniqueness; execution is
// deliberately handled by the worker layer.
func (u *UseCase) CreateFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, releaseID, applicationID, environmentID, runtimeTargetID, idempotencyKey, requestID string,
	options ...ReleaseOptions,
) (Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentCreate); err != nil {
		return Deployment{}, err
	}
	if u.transaction == nil || u.audit == nil {
		return Deployment{}, ErrFormalSecurity
	}
	id, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	item, err := NewFormal(id, projectID, releaseID, applicationID, environmentID, runtimeTargetID, idempotencyKey, u.now())
	if err != nil {
		return Deployment{}, err
	}
	if len(options) > 1 {
		return Deployment{}, ErrInvalidStrategy
	}
	if len(options) == 1 {
		item.Bindings = options[0].Bindings
		if !item.Bindings.Valid() {
			return Deployment{}, ErrInvalidStrategy
		}
		item.Strategy = options[0].Strategy
		item.Rollout = options[0].Rollout
		if !item.Rollout.Valid(item.Strategy) {
			return Deployment{}, ErrInvalidStrategy
		}
	}
	item.OrganizationID = principal.OrganizationID
	if u.formalReferences == nil {
		return Deployment{}, ErrReferenceLookup
	}
	if err := u.formalReferences.ValidateProject(ctx, principal.OrganizationID, item.ProjectID); err != nil {
		return Deployment{}, err
	}
	if existing, replayed, err := u.findReplay(ctx, item); err != nil {
		return Deployment{}, err
	} else if replayed {
		return existing, nil
	}
	if err := u.formalReferences.Validate(
		ctx, item.ProjectID, item.ReleaseID, item.ApplicationID, item.EnvironmentID, item.RuntimeTargetID,
	); err != nil {
		return Deployment{}, err
	}
	if err := u.evaluateAdmission(ctx, &item); err != nil {
		return Deployment{}, err
	}
	return u.persistFormal(ctx, principal, item, requestID, AuditActionCreate)
}

// CreateAutomatic creates the same immutable Deployment used by the public
// API, but only through the narrow Artifact delivery boundary. It cannot
// bypass Project ownership, development-only policy, target readiness,
// idempotency, or transactional audit.
func (u *UseCase) CreateAutomatic(
	ctx context.Context,
	input AutomaticDeploymentInput,
) (Deployment, error) {
	if u.automaticReferences == nil {
		return Deployment{}, ErrAutomaticDeploymentUnavailable
	}
	if u.transaction == nil || u.audit == nil {
		return Deployment{}, ErrFormalSecurity
	}
	id, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	hash := sha256.Sum256([]byte(
		input.ArtifactID + "\x00" + input.EnvironmentID + "\x00" + input.RuntimeTargetID,
	))
	item, err := NewAutomatic(id, "auto:"+hex.EncodeToString(hash[:]), input, u.now())
	if err != nil {
		return Deployment{}, err
	}
	if err := u.automaticReferences.ValidateProject(
		ctx, item.OrganizationID, item.ProjectID,
	); err != nil {
		return Deployment{}, err
	}
	if existing, replayed, err := u.findReplay(ctx, item); err != nil {
		return Deployment{}, err
	} else if replayed {
		return existing, nil
	}
	if err := u.automaticReferences.ValidateAutomatic(
		ctx, item.ProjectID, item.ReleaseID, item.ApplicationID,
		item.EnvironmentID, item.RuntimeTargetID,
	); err != nil {
		return Deployment{}, err
	}
	if err := u.evaluateAdmission(ctx, &item); err != nil {
		return Deployment{}, err
	}
	principal := security.Principal{
		UserID: "system:auto-deployment", OrganizationID: item.OrganizationID,
		SessionID: "system:auto-deployment", Role: security.RoleMaintainer,
	}
	return u.persistFormal(
		ctx, principal, item, "artifact:"+item.SourceArtifactID, AuditActionAutomatic,
	)
}

func (u *UseCase) ListFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID, environmentID string,
) ([]Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentRead); err != nil {
		return nil, err
	}
	if u.formalReferences == nil {
		return nil, ErrReferenceLookup
	}
	if err := u.formalReferences.ValidateProject(ctx, principal.OrganizationID, projectID); err != nil {
		return nil, err
	}
	return u.repo.List(ctx, projectID, applicationID, environmentID)
}

func (u *UseCase) GetFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, deploymentID string,
) (Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentRead); err != nil {
		return Deployment{}, err
	}
	if u.formalReferences == nil {
		return Deployment{}, ErrReferenceLookup
	}
	if err := u.formalReferences.ValidateProject(ctx, principal.OrganizationID, projectID); err != nil {
		return Deployment{}, err
	}
	return u.repo.Get(ctx, projectID, deploymentID)
}

func (u *UseCase) CancelFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, deploymentID, requestID string,
) (Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentCancel); err != nil {
		return Deployment{}, err
	}
	if u.formalReferences == nil {
		return Deployment{}, ErrReferenceLookup
	}
	if u.transaction == nil || u.audit == nil {
		return Deployment{}, ErrFormalSecurity
	}
	if err := u.formalReferences.ValidateProject(ctx, principal.OrganizationID, projectID); err != nil {
		return Deployment{}, err
	}
	item, err := u.repo.Get(ctx, projectID, deploymentID)
	if err != nil {
		return Deployment{}, err
	}
	expectedVersion := item.Version
	now := u.now().UTC()
	if err := item.Cancel(now); err != nil {
		return Deployment{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		saved, saveErr := u.repo.Save(transactionContext, item, expectedVersion)
		if saveErr != nil {
			return saveErr
		}
		item = saved
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
			ActorID: principal.UserID, Action: AuditActionCancel, ResourceType: "deployment",
			ResourceID: item.ID, RequestID: requestID, CreatedAt: now,
		})
	})
	return item, err
}

func (u *UseCase) RetryFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, sourceDeploymentID, idempotencyKey, requestID string,
) (Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentCreate); err != nil {
		return Deployment{}, err
	}
	return u.createDerivedFormal(
		ctx, principal, projectID, sourceDeploymentID, "", idempotencyKey, requestID, AuditActionRetry, false,
	)
}

func (u *UseCase) RollbackFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, sourceDeploymentID, releaseID, idempotencyKey, requestID string,
) (Deployment, error) {
	if err := principal.Require(security.PermissionDeploymentRollback); err != nil {
		return Deployment{}, err
	}
	return u.createDerivedFormal(
		ctx, principal, projectID, sourceDeploymentID, releaseID, idempotencyKey, requestID, AuditActionRollback, false,
	)
}

func (u *UseCase) RollbackWatched(ctx context.Context, d Deployment, release string) (Deployment, error) {
	const actor = "system:rollout-monitor"
	p := security.Principal{OrganizationID: d.OrganizationID, UserID: actor, SessionID: actor, Role: security.RoleMaintainer}
	key := "watch:" + d.ID
	return u.createDerivedFormal(ctx, p, d.ProjectID, d.ID, release, key, key, AuditActionRollback, true)
}

func (u *UseCase) createDerivedFormal(
	ctx context.Context,
	principal security.Principal,
	projectID, sourceDeploymentID, releaseID, idempotencyKey, requestID, action string, monitored bool,
) (Deployment, error) {
	if u.formalReferences == nil {
		return Deployment{}, ErrReferenceLookup
	}
	if u.transaction == nil || u.audit == nil {
		return Deployment{}, ErrFormalSecurity
	}
	if err := u.formalReferences.ValidateProject(ctx, principal.OrganizationID, projectID); err != nil {
		return Deployment{}, err
	}
	source, err := u.repo.Get(ctx, projectID, sourceDeploymentID)
	if err != nil {
		return Deployment{}, err
	}
	id, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	var item Deployment
	switch action {
	case AuditActionRetry:
		item, err = source.Retry(id, idempotencyKey, u.now())
	case AuditActionRollback:
		item, err = source.Rollback(id, releaseID, idempotencyKey, u.now())
		if monitored {
			eligible := source.Rollout.Watch
			if principal.UserID == "system:group-recovery" {
				eligible = source.TriggerSource == TriggerSourceAutomatic && source.SourceBuildID != ""
			}
			if source.OrganizationID != principal.OrganizationID || !eligible || source.Status != StatusSucceeded || source.CutoverSequence == 0 {
				return Deployment{}, ErrStaleExecution
			}
			item.ExpectedSequence = source.CutoverSequence
			item.RequestedBy = principal.UserID
		}
	default:
		return Deployment{}, ErrInvalidTransition
	}
	if err != nil {
		return Deployment{}, err
	}
	if existing, replayed, replayErr := u.findReplay(ctx, item); replayErr != nil {
		return Deployment{}, replayErr
	} else if replayed {
		return existing, nil
	}
	if err := u.formalReferences.Validate(
		ctx, item.ProjectID, item.ReleaseID, item.ApplicationID, item.EnvironmentID, item.RuntimeTargetID,
	); err != nil {
		return Deployment{}, err
	}
	if action == AuditActionRollback {
		succeeded, succeededErr := u.repo.HasSucceeded(
			ctx, item.ProjectID, item.ReleaseID, item.ApplicationID, item.EnvironmentID, item.RuntimeTargetID,
		)
		if succeededErr != nil {
			return Deployment{}, succeededErr
		}
		if !succeeded {
			return Deployment{}, ErrRollbackNotSucceeded
		}
	}
	if err := u.evaluateAdmission(ctx, &item); err != nil {
		return Deployment{}, err
	}
	return u.persistFormal(ctx, principal, item, requestID, action)
}

func (u *UseCase) evaluateAdmission(ctx context.Context, item *Deployment) error {
	if u.admission == nil {
		return ErrAdmissionUnavailable
	}
	snapshot, err := u.admission.EvaluateAdmission(ctx, AdmissionRequest{
		OrganizationID: item.OrganizationID, ProjectID: item.ProjectID, ReleaseID: item.ReleaseID,
		ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID,
	})
	if err != nil {
		return err
	}
	if snapshot.Validate() != nil || snapshot.Decision == AdmissionDenied {
		return ErrAdmissionUnavailable
	}
	item.Admission = snapshot
	return nil
}

func (u *UseCase) findReplay(ctx context.Context, intent Deployment) (Deployment, bool, error) {
	existing, err := u.repo.GetByIdempotency(ctx, intent.ProjectID, intent.IdempotencyKey)
	if errors.Is(err, ErrNotFound) {
		return Deployment{}, false, nil
	}
	if err != nil {
		return Deployment{}, false, err
	}
	if existing.ReleaseID != intent.ReleaseID || existing.ApplicationID != intent.ApplicationID ||
		existing.EnvironmentID != intent.EnvironmentID || existing.RuntimeTargetID != intent.RuntimeTargetID ||
		!existing.Bindings.Equal(intent.Bindings) || existing.Rollout != intent.Rollout || existing.Strategy != intent.Strategy || existing.Operation != intent.Operation || existing.TriggerSource != intent.TriggerSource ||
		existing.SourceArtifactID != intent.SourceArtifactID || existing.SourceBuildID != intent.SourceBuildID ||
		existing.BuildConfigurationID != intent.BuildConfigurationID ||
		existing.SourceDeploymentID != intent.SourceDeploymentID {
		return Deployment{}, false, ErrIdempotencyMismatch
	}
	return existing, true, nil
}

func (u *UseCase) persistFormal(
	ctx context.Context,
	principal security.Principal,
	item Deployment,
	requestID, action string,
) (Deployment, error) {
	if !item.Bindings.Empty() {
		if err := principal.Require(security.PermissionRuntimeTargetWrite); err != nil {
			return Deployment{}, err
		}
	}
	if item.Rollout.Watch {
		if err := principal.Require(security.PermissionDeploymentRollback); err != nil {
			return Deployment{}, err
		}
	}
	auditID, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	now := u.now().UTC()
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if u.resourceFence == nil {
			return ErrReferenceLookup
		}
		active, fenceErr := u.resourceFence.FenceProductResourceAdmission(
			transactionContext, item.ProjectID, item.ApplicationID, item.EnvironmentID,
		)
		if fenceErr != nil {
			return fenceErr
		}
		if !active {
			return ErrApplicationNotFound
		}
		if item.Admission.EnvironmentStage == "production" {
			if item.TriggerSource == TriggerSourceAutomatic {
				return ErrAutomaticDeploymentNotAllowed
			}
			item.RequestedBy = principal.UserID
			item.Status = StatusPendingApproval
		}
		created, createErr := u.repo.Create(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: item.ProjectID,
			ActorID: principal.UserID, Action: action, ResourceType: "deployment",
			ResourceID: item.ID, RequestID: requestID, CreatedAt: now,
		})
	})
	if errors.Is(err, ErrDuplicateIdempotency) {
		existing, replayed, replayErr := u.findReplay(ctx, item)
		if replayErr != nil {
			return Deployment{}, replayErr
		}
		if replayed {
			return existing, nil
		}
	}
	return item, err
}

// ReviewFormal separates the production requester from the reviewer. Pending
// requests cannot be leased. Only an audited compare-and-swap can queue one.
func (u *UseCase) ReviewFormal(ctx context.Context, p security.Principal, project, id string, approve bool, requestID string) (Deployment, error) {
	if err := p.Require(security.PermissionDeploymentRollback); err != nil {
		return Deployment{}, err
	}
	if u.transaction == nil || u.audit == nil || u.formalReferences == nil || u.resourceFence == nil {
		return Deployment{}, ErrFormalSecurity
	}
	if err := u.formalReferences.ValidateProject(ctx, p.OrganizationID, project); err != nil {
		return Deployment{}, err
	}
	item, err := u.repo.Get(ctx, project, id)
	if err != nil {
		return Deployment{}, err
	}
	if item.OrganizationID != p.OrganizationID {
		return Deployment{}, ErrNotFound
	}
	if item.Status != StatusPendingApproval || item.RequestedBy == "" || item.Admission.EnvironmentStage != "production" {
		return Deployment{}, ErrInvalidTransition
	}
	if item.RequestedBy == p.UserID {
		return Deployment{}, security.ErrForbidden
	}
	version := item.Version
	eventID, err := u.newID()
	if err != nil {
		return Deployment{}, err
	}
	action := "deployment.reject"
	item.Status = StatusCanceled
	if approve {
		if err = u.formalReferences.Validate(ctx, project, item.ReleaseID, item.ApplicationID, item.EnvironmentID, item.RuntimeTargetID); err != nil {
			return Deployment{}, err
		}
		if err = u.evaluateAdmission(ctx, &item); err != nil {
			return Deployment{}, err
		}
		if item.Admission.EnvironmentStage != "production" {
			return Deployment{}, ErrInvalidTransition
		}
		action = "deployment.approve"
		item.Status = StatusQueued
	}
	item.ReviewedBy = p.UserID
	item.UpdatedAt = u.now().UTC()
	var saved Deployment
	err = u.transaction.WithinTransaction(ctx, func(tx context.Context) error {
		if approve {
			active, e := u.resourceFence.FenceProductResourceAdmission(tx, project, item.ApplicationID, item.EnvironmentID)
			if e != nil {
				return e
			}
			if !active {
				return ErrApplicationNotFound
			}
		}
		result, e := u.repo.Save(tx, item, version)
		if e != nil {
			return e
		}
		saved = result
		return u.audit.Record(tx, sharedaudit.Event{ID: eventID, OrganizationID: p.OrganizationID, ProjectID: project, ActorID: p.UserID, Action: action, ResourceType: "deployment", ResourceID: id, RequestID: requestID, CreatedAt: item.UpdatedAt})
	})
	return saved, err
}

type ReleaseOptions struct {
	Bindings runtimeidentity.Bindings
	Strategy string
	Rollout  rollout.Policy
}
