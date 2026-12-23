package biz

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"time"

	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimespec"
)

var (
	ErrCutoverConflict    = errors.New("runtime cutover watermark conflicts with lifecycle operation")
	ErrExecutionRetryable = errors.New("deployment execution outcome is ambiguous and must be retried")
)

type FailureCategory string

const (
	FailureConfiguration     FailureCategory = "configuration"
	FailureCredential        FailureCategory = "credential"
	FailureTargetUnreachable FailureCategory = "target_unreachable"
	FailureImagePull         FailureCategory = "image_pull"
	FailureRolloutLatency    FailureCategory = "rollout_latency"
	FailureRolloutErrors     FailureCategory = "rollout_errors"
	FailureRolloutSamples    FailureCategory = "rollout_samples"
	FailureRuntime           FailureCategory = "runtime"
	FailureUnsupportedTarget FailureCategory = "unsupported_target"
	FailureUnknown           FailureCategory = "unknown"
)

func (c FailureCategory) Valid() bool {
	switch c {
	case FailureConfiguration, FailureCredential, FailureTargetUnreachable,
		FailureImagePull, FailureRuntime, FailureUnsupportedTarget, FailureUnknown, FailureRolloutErrors, FailureRolloutLatency, FailureRolloutSamples:
		return true
	default:
		return false
	}
}

// ExecutionError carries a safe category across the runtime boundary. Cause is
// retained for internal diagnostics but must never be returned through the API.
type ExecutionError struct {
	Category FailureCategory
	Cause    error
}

func (e *ExecutionError) Error() string {
	if e == nil || !e.Category.Valid() {
		return string(FailureUnknown)
	}
	return string(e.Category)
}

func (e *ExecutionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func CategorizeExecutionError(err error, fallback FailureCategory) FailureCategory {
	var executionError *ExecutionError
	if errors.As(err, &executionError) && executionError.Category.Valid() {
		return executionError.Category
	}
	if fallback.Valid() {
		return fallback
	}
	return FailureUnknown
}

type ExecutionPlan struct {
	Bindings            runtimeidentity.Bindings
	DeploymentID        string
	WorkerID            string
	FencingToken        uint64
	CutoverSequence     uint64
	OrganizationID      string
	ProjectID           string
	ReleaseID           string
	ApplicationID       string
	EnvironmentID       string
	RuntimeTargetID     string
	ImageDigest         string
	TargetConnection    runtimeaccess.Connection
	RegistryServer      string
	RegistryUsername    string
	RegistryPasswordRef string
	RuntimeSpec         runtimespec.Spec
	EnvironmentBindings map[string]string
	Environment         []string
	ContainerName       string
	ManagedIngress      bool
	ManagedHostID       string
}

type RuntimeCredential struct {
	DirectDocker          *DirectDockerCredential
	RegistryAuthorization []byte
}

type DirectDockerCredential struct {
	CACertificate     []byte
	ClientCertificate []byte
	ClientKey         []byte
}

type ExecutionResolver interface {
	ResolveExecution(context.Context, Deployment) (ExecutionPlan, error)
}

type CancellationExecutionResolver interface {
	ResolveCancellation(context.Context, Deployment) (ExecutionPlan, error)
}

type CredentialResolver interface {
	ResolveCredential(context.Context, runtimeaccess.Connection) (RuntimeCredential, error)
}

type RegistryCredentialResolver interface {
	ResolveRegistryAuthorization(
		context.Context,
		string,
		string,
		string,
	) ([]byte, error)
}

type ConfigurationResolver interface {
	ResolveConfigurationValue(context.Context, string) (string, error)
}

type FenceValidator interface {
	ValidateFence(
		context.Context,
		string,
		string,
		string,
		uint64,
		time.Time,
	) error
}

type RuntimeGateway interface {
	Prepare(context.Context, ExecutionPlan, RuntimeCredential) error
	Deploy(context.Context, ExecutionPlan, RuntimeCredential) error
	Cancel(context.Context, ExecutionPlan, RuntimeCredential) error
}

// ManagedIngressRuntimeGateway exposes the recoverable runtime phases needed
// by managed HTTP ingress. Activate deliberately preserves the previous
// backend; Retire is called only after the route commit and bounded drain.
type ManagedIngressRuntimeGateway interface {
	Stage(context.Context, ExecutionPlan, RuntimeCredential) error
	Activate(context.Context, ExecutionPlan) error
	ActivatePrepared(context.Context, ExecutionPlan, ExecutionPlan) error
	CancelPrepared(context.Context, ExecutionPlan, ExecutionPlan) error
	Retire(context.Context, ExecutionPlan) error
}

// RuntimeLifecycleGateway is intentionally separate from normal deployment
// cancellation. A completed deployment no longer has an active worker lease;
// lifecycle cleanup therefore matches the stable slot by deployment and
// cutover sequence, then releases its Agent watermark as a distinct step.
type RuntimeLifecycleGateway interface {
	RemoveRuntime(context.Context, ExecutionPlan, RuntimeCredential) error
	ReleaseCutoverWatermark(context.Context, ExecutionPlan) error
}

type Executor interface {
	Prepare(context.Context, Deployment) error
	Deploy(context.Context, Deployment) error
	Commit(context.Context, Deployment) error
	Cancel(context.Context, Deployment) error
}

// Clear wipes the credential buffers shared with the runtime client.
func (c *RuntimeCredential) Clear() {
	clear(c.RegistryAuthorization)
	if d := c.DirectDocker; d != nil {
		clear(d.CACertificate)
		clear(d.ClientCertificate)
		clear(d.ClientKey)
	}
}
