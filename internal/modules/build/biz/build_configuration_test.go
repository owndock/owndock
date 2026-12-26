package biz

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/runtimespec"
)

func TestBuildConfigurationNormalizesSafeDefaults(t *testing.T) {
	item, err := NewBuildConfiguration(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"", "", []string{"refs/tags/v1.0.0", "refs/heads/main"},
		"registry-1", "registry.example.com/team/api", "",
		BuildResources{}, 0, 0, true, "user-1", time.Unix(100, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	if item.DockerfilePath != "Dockerfile" || item.ContextPath != "." ||
		item.ImageRepository != "registry.example.com/team/api" ||
		item.TargetPlatform != BuildPlatformLinuxAMD64 ||
		item.Resources.CPUMilli != DefaultBuildCPUMilli ||
		item.TimeoutSeconds != DefaultBuildTimeoutSeconds || item.MaxConcurrency != 1 ||
		item.ReleaseRuntimeSpec.Resources.CPUMilli != runtimespec.DefaultCPUMilli ||
		item.ReleaseRuntimeSpec.Resources.MemoryBytes != runtimespec.DefaultMemoryBytes ||
		!reflect.DeepEqual(item.AllowedRefs, []string{"refs/heads/main", "refs/tags/v1.0.0"}) {
		t.Fatalf("configuration defaults = %+v", item)
	}
}

func TestBuildConfigurationNormalizesAndSnapshotsReleaseRuntimeSpec(t *testing.T) {
	item, err := NewBuildConfigurationWithReleaseSpec(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{}, 0, 0, true, runtimespec.Spec{
			Ports:           []runtimespec.Port{{Name: "http", ContainerPort: 8080}},
			EnvironmentKeys: []string{"DATABASE_URL"},
		}, "user-1", time.Unix(100, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	if item.ReleaseRuntimeSpec.Ports[0].Protocol != "tcp" ||
		item.ReleaseRuntimeSpec.Resources.CPUMilli != runtimespec.DefaultCPUMilli {
		t.Fatalf("release runtime spec = %+v", item.ReleaseRuntimeSpec)
	}
	snapshot := item.Snapshot()
	item.ReleaseRuntimeSpec.Ports[0].Name = "changed"
	if snapshot.ReleaseRuntimeSpec.Ports[0].Name != "http" {
		t.Fatalf("snapshot changed with configuration: %+v", snapshot.ReleaseRuntimeSpec)
	}
}

func TestBuildConfigurationNormalizesAutomaticDevelopmentTargets(t *testing.T) {
	item, err := NewBuildConfigurationWithDeliverySpec(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{}, 0, 0, true, runtimespec.Spec{},
		[]AutomaticDeploymentRule{
			{EnvironmentID: "environment-b", RuntimeTargetID: "target-b"},
			{EnvironmentID: "environment-a", RuntimeTargetID: "target-a"},
		}, "user-1", time.Unix(100, 0),
	)
	if err != nil || len(item.AutomaticDeployments) != 2 ||
		item.AutomaticDeployments[0].EnvironmentID != "environment-a" {
		t.Fatalf("automatic deployment configuration = %+v/%v", item, err)
	}
	snapshot := item.Snapshot()
	item.AutomaticDeployments[0].EnvironmentID = "changed"
	if snapshot.AutomaticDeployments[0].EnvironmentID != "environment-a" {
		t.Fatalf("automatic deployment snapshot changed = %+v", snapshot.AutomaticDeployments)
	}
	_, err = NewBuildConfigurationWithDeliverySpec(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{}, 0, 0, false, runtimespec.Spec{},
		[]AutomaticDeploymentRule{{EnvironmentID: "environment-a", RuntimeTargetID: "target-a"}},
		"user-1", time.Unix(100, 0),
	)
	if !errors.Is(err, ErrInvalidBuildConfiguration) {
		t.Fatalf("automatic deployment without Release error = %v", err)
	}
}

func TestBuildConfigurationRejectsUnsafeInputs(t *testing.T) {
	base := func() (BuildConfiguration, error) {
		return NewBuildConfiguration(
			"configuration-1", "project-1", "application-1", "API build", "source-1",
			"services/api/Dockerfile", "services/api", []string{"refs/heads/main"},
			"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
			BuildResources{}, 0, 0, false, "user-1", time.Unix(100, 0),
		)
	}
	if _, err := base(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*BuildConfiguration)
	}{
		{name: "dockerfile traversal", mutate: func(c *BuildConfiguration) { c.DockerfilePath = "../Dockerfile" }},
		{name: "dockerfile outside context", mutate: func(c *BuildConfiguration) { c.DockerfilePath = "Dockerfile" }},
		{name: "dockerfile equals directory", mutate: func(c *BuildConfiguration) { c.DockerfilePath = c.ContextPath }},
		{name: "absolute context", mutate: func(c *BuildConfiguration) { c.ContextPath = "/workspace" }},
		{name: "branch shorthand", mutate: func(c *BuildConfiguration) { c.AllowedRefs = []string{"main"} }},
		{name: "remote wildcard", mutate: func(c *BuildConfiguration) { c.AllowedRefs = []string{"refs/heads/*"} }},
		{name: "duplicate ref", mutate: func(c *BuildConfiguration) { c.AllowedRefs = []string{"refs/heads/main", "refs/heads/main"} }},
		{name: "tagged image", mutate: func(c *BuildConfiguration) { c.ImageRepository = "registry.example.com/team/api:latest" }},
		{name: "excessive CPU", mutate: func(c *BuildConfiguration) { c.Resources.CPUMilli = 16_001 }},
		{name: "excessive timeout", mutate: func(c *BuildConfiguration) { c.TimeoutSeconds = 7_201 }},
		{name: "excessive concurrency", mutate: func(c *BuildConfiguration) { c.MaxConcurrency = 5 }},
		{name: "invalid release port", mutate: func(c *BuildConfiguration) {
			c.ReleaseRuntimeSpec.Ports = []runtimespec.Port{{Name: "HTTP", ContainerPort: 8080}}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			item, _ := base()
			test.mutate(&item)
			if _, err := normalizeBuildConfiguration(item); !errors.Is(err, ErrInvalidBuildConfiguration) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestBuildConfigurationRejectsPartialResourceDefaults(t *testing.T) {
	_, err := NewBuildConfiguration(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{CPUMilli: 1_000}, 0, 0, false, "user-1", time.Unix(100, 0),
	)
	if !errors.Is(err, ErrInvalidBuildConfiguration) {
		t.Fatalf("partial resources error = %v", err)
	}
}

func TestBuildConfigurationPatchCreatesNewVersion(t *testing.T) {
	item, err := NewBuildConfiguration(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{}, 0, 0, false, "user-1", time.Unix(100, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	name := "API release build"
	autoRelease := true
	updated, err := item.Apply(BuildConfigurationPatch{
		Name: &name, AutoCreateRelease: &autoRelease,
	}, "user-2", time.Unix(200, 0))
	if err != nil || updated.Version != 2 || updated.Name != name ||
		!updated.AutoCreateRelease || updated.UpdatedBy != "user-2" ||
		item.Version != 1 || item.AutoCreateRelease {
		t.Fatalf("updated/original = %+v / %+v, %v", updated, item, err)
	}
}

func TestBuildConfigurationPatchDoesNotDefaultExplicitPartialValues(t *testing.T) {
	item, err := NewBuildConfiguration(
		"configuration-1", "project-1", "application-1", "API build", "source-1",
		"Dockerfile", ".", []string{"refs/heads/main"},
		"registry-1", "registry.example.com/team/api", BuildPlatformLinuxAMD64,
		BuildResources{}, 0, 0, false, "user-1", time.Unix(100, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	partialResources := BuildResources{CPUMilli: 1_000}
	if _, err := item.Apply(BuildConfigurationPatch{Resources: &partialResources}, "user-2", time.Unix(200, 0)); !errors.Is(err, ErrInvalidBuildConfiguration) {
		t.Fatalf("partial resources error = %v", err)
	}
	emptyDockerfile := ""
	if _, err := item.Apply(BuildConfigurationPatch{DockerfilePath: &emptyDockerfile}, "user-2", time.Unix(200, 0)); !errors.Is(err, ErrInvalidBuildConfiguration) {
		t.Fatalf("empty dockerfile error = %v", err)
	}
}

func TestBoundedHistoryRestore(t *testing.T) {
	c, err := NewBuildConfiguration("config", "project", "app", "api", "source", "", "", []string{"refs/heads/main"}, "registry", "registry.example.com/team/api", "", BuildResources{}, 0, 0, true, "user", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 23; i++ {
		v := int64(600 + i)
		c, err = c.Apply(BuildConfigurationPatch{TimeoutSeconds: &v}, "user", time.Unix(200+int64(i), 0))
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(c.History) != 20 || c.History[19].Version != 4 || len(c.History[0].History) > 0 {
		t.Fatal("history not bounded")
	}
	restored, err := c.Apply(BuildConfigurationPatch{RestoreVersion: 4}, "user", time.Unix(400, 0))
	if err != nil || restored.Version != 25 || restored.TimeoutSeconds != 602 || restored.History[0].Version != 24 {
		t.Fatal(err, restored.Version)
	}
	for _, p := range []BuildConfigurationPatch{{RestoreVersion: 1}, {RestoreVersion: 4, Name: &c.Name}} {
		if _, err = c.Apply(p, "user", time.Unix(400, 0)); err == nil {
			t.Fatal("invalid restore accepted")
		}
	}
}

func TestGitBuildSchedule(t *testing.T) {
	c, err := NewBuildConfiguration("config", "project", "app", "api", "source", "", "", []string{"refs/heads/main"}, "registry", "registry.example.com/team/api", "", BuildResources{}, 0, 0, true, "user", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(200, 0)
	for _, s := range []Schedule{{Ref: "refs/heads/other", Minutes: 1}, {Minutes: 10}, {Ref: "refs/heads/main", Minutes: 43201}} {
		if _, err := c.Apply(BuildConfigurationPatch{Schedule: &s}, "user", now); err == nil {
			t.Fatal(s)
		}
	}
	c, err = c.Apply(BuildConfigurationPatch{Schedule: &Schedule{Ref: "refs/heads/main", Minutes: 2}}, "user", now)
	if err != nil || !c.NextBuild.Equal(now.Add(2*time.Minute)) {
		t.Fatal(err, c.NextBuild)
	}
	c, err = c.Apply(BuildConfigurationPatch{Schedule: &Schedule{}}, "user", now)
	if err != nil || !c.NextBuild.IsZero() {
		t.Fatal(err, c.NextBuild)
	}
}

func TestBuildPlatformSets(t *testing.T) {
	for platform, want := range map[BuildPlatform]bool{
		"linux/amd64": true, "linux/arm64": true, "linux/amd64,linux/arm64": true,
		"linux/amd64,linux/amd64": false, "linux/amd64,windows/amd64": false, "": false,
	} {
		if platform.Valid() != want {
			t.Errorf("platform %q", platform)
		}
	}
}

func TestDeploymentOrderWithinEnvironment(t *testing.T) {
	rules, ok := normalizeAutomaticDeployments([]AutomaticDeploymentRule{
		{EnvironmentID: "dev", RuntimeTargetID: "target-z"},
		{EnvironmentID: "abc", RuntimeTargetID: "target-q"},
		{EnvironmentID: "dev", RuntimeTargetID: "target-a"},
	})
	if !ok || rules[1].RuntimeTargetID != "target-z" || rules[2].RuntimeTargetID != "target-a" {
		t.Fatal(rules)
	}
}
