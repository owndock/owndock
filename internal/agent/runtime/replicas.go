package agentruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

const copyLabel = "net.owndock.replica_of"

func copyName(name string, n int) string { return fmt.Sprintf("%s-replica-%d", name, n) }
func canReplicate(c container.InspectResponse) bool {
	return replicaSpec(c) && c.State.Running && !c.State.Paused && !c.State.Restarting && c.State.Health != nil && c.State.Health.Status == container.Healthy
}
func replicaSpec(c container.InspectResponse) bool {
	if c.Config == nil || c.HostConfig == nil || c.State == nil || c.HostConfig.NanoCPUs < 10000000 || c.HostConfig.Memory <= 0 || c.NetworkSettings == nil || len(c.NetworkSettings.Networks) != 1 || len(c.Mounts) > 0 || len(c.Config.Volumes) > 0 || len(c.HostConfig.PortBindings) > 0 || c.Config.Healthcheck == nil || len(c.Config.Healthcheck.Test) == 0 {
		return false
	}
	ep := c.NetworkSettings.Networks[agentprotocol.ManagedIngressNetwork]
	alias, err := agentprotocol.DeploymentBackendAlias(c.Config.Labels[deploymentLabel])
	return err == nil && ep != nil && slices.Contains(ep.Aliases, alias)
}

// Update only the version-specific proxy. The public rollout weights and
// private probe stay unchanged. A concurrent Caddy reload invalidates the ETag.
func (e *DockerExecutor) routeReplicas(ctx context.Context, dep string, names []string, check, offline bool) bool {
	if e.ingress == nil {
		return false
	}
	g, ok := e.ingress.gateway.(*CaddyGateway)
	alias, err := agentprotocol.DeploymentBackendAlias(dep)
	if !ok || err != nil {
		return false
	}
	e.ingress.mu.Lock()
	defer e.ingress.mu.Unlock()
	url := "http://unix/config/apps/http/servers/" + alias + "/routes"
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := g.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	tag := resp.Header.Get("ETag")
	if resp.StatusCode == http.StatusNotFound && !check && len(names) == 0 {
		return true
	}
	if resp.StatusCode != 200 || tag == "" {
		return false
	}
	var routes []caddyRoute
	if json.NewDecoder(io.LimitReader(resp.Body, maximumCaddyConfig)).Decode(&routes) != nil || len(routes) == 0 {
		return false
	}
	changed := false
	for _, r := range routes {
		if len(r.Handle) != 1 || r.Handle[0].Handler != "reverse_proxy" || len(r.Handle[0].Upstreams) == 0 {
			return false
		}
		h := &r.Handle[0]
		host, port, err := net.SplitHostPort(h.Upstreams[0].Dial)
		suffix := strings.TrimPrefix(host, alias+"-replica-")
		if err != nil || host != alias && !(len(suffix) == 1 && suffix[0] >= '2' && suffix[0] <= '8') {
			return false
		}
		pool := []caddyUpstream{}
		if !offline || len(names) == 0 {
			pool = append(pool, caddyUpstream{Dial: net.JoinHostPort(alias, port)})
		}
		for _, name := range names {
			pool = append(pool, caddyUpstream{Dial: net.JoinHostPort(name, port)})
		}
		if !slices.Equal(h.Upstreams, pool) {
			changed = true
			h.Upstreams = pool
		}
	}
	if check || !changed {
		return true
	}
	data, err := json.Marshal(routes)
	if err != nil {
		return false
	}
	req, _ = http.NewRequestWithContext(ctx, "PATCH", url, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Match", tag)
	result, err := g.client.Do(req)
	if err != nil {
		return false
	}
	defer result.Body.Close()
	return result.StatusCode/100 == 2
}
func ownsCopy(c container.InspectResponse, key string, x agentprotocol.ContainerControl) bool {
	if c.Config == nil {
		return false
	}
	l := c.Config.Labels
	return l[copyLabel] == key && l[projectLabel] == x.ProjectID && l[managedHostLabel] == x.ManagedHostID && l[organizationLabel] == x.OrganizationID && l[runtimeTargetLabel] == x.RuntimeTargetID
}
func removeCopies(ctx context.Context, engine dockerDeploymentEngine, key string, x agentprotocol.ContainerControl, keep int) bool {
	for n := 8; n > keep; n-- {
		r, err := engine.ContainerInspect(ctx, copyName(key, n), client.ContainerInspectOptions{})
		if cerrdefs.IsNotFound(err) {
			continue
		}
		if err != nil || !ownsCopy(r.Container, key, x) {
			return false
		}
		if _, err = engine.ContainerRemove(ctx, r.Container.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil && !cerrdefs.IsNotFound(err) {
			return false
		}
	}
	return true
}
func (e *DockerExecutor) reconcileReplicas(ctx context.Context, key string, x agentprotocol.ContainerControl, log *slog.Logger) {
	engine, err := e.newDeploymentEngine(e.socketPath)
	if err != nil {
		return
	}
	defer engine.Close()
	ctl, ok := engine.(statsEngine)
	if !ok {
		return
	}
	s := &e.scaling
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rules[key].Task != x.Task {
		return
	}
	r, err := engine.ContainerInspect(ctx, key, client.ContainerInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		removeCopies(ctx, engine, key, x, 1)
		s.ready[key] = 0
		return
	}
	c := r.Container
	if err != nil || c.Config == nil {
		return
	}
	l := c.Config.Labels
	expected, err := runtimeidentity.ContainerName(x.ProjectID, l[applicationLabel], l[environmentLabel], x.RuntimeTargetID)
	if err != nil || key != expected || strings.TrimPrefix(c.Name, "/") != key || l[projectLabel] != x.ProjectID || l[organizationLabel] != x.OrganizationID || l[managedHostLabel] != x.ManagedHostID || l[runtimeTargetLabel] != x.RuntimeTargetID {
		return
	}
	dep := l[deploymentLabel]
	alias, err := agentprotocol.DeploymentBackendAlias(dep)
	if err != nil {
		return
	}
	if !replicaSpec(c) {
		if e.routeReplicas(ctx, dep, nil, false, false) {
			removeCopies(ctx, engine, key, x, 1)
			s.ready[key] = 0
		}
		return
	}
	b := x.Task.Replicas
	ids := []string{c.ID}
	names := []string{}
	count := 1
	stale := false
	for n := 2; n <= 8; n++ {
		name := copyName(key, n)
		q, err := engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
		if cerrdefs.IsNotFound(err) {
			continue
		}
		v := q.Container
		if err != nil || !ownsCopy(v, key, x) {
			return
		}
		epOK := v.NetworkSettings != nil && v.NetworkSettings.Networks[agentprotocol.ManagedIngressNetwork] != nil && slices.Contains(v.NetworkSettings.Networks[agentprotocol.ManagedIngressNetwork].Aliases, copyName(alias, n))
		if !epOK || n != count+1 || n > b.Max || v.Config.Labels[deploymentLabel] != dep || v.Image != c.Image || v.State == nil || !v.State.Running || v.State.Health == nil || v.State.Health.Status == container.Unhealthy {
			stale = true
			break
		}
		count = n
		if v.State.Health.Status == container.Healthy && !v.State.Paused && !v.State.Restarting {
			ids = append(ids, v.ID)
			names = append(names, copyName(alias, n))
		}
	}
	offline := !canReplicate(c)
	if !e.routeReplicas(ctx, dep, names, false, offline) {
		return
	}
	s.ready[key] = len(ids)
	if offline {
		s.ready[key]--
		return
	}
	if stale {
		removeCopies(ctx, engine, key, x, count)
		return
	}
	if count != len(ids) {
		return
	}
	quota := c.HostConfig.NanoCPUs / 1000000
	var used uint64
	var at time.Time
	for _, id := range ids {
		res, err := ctl.ContainerStats(ctx, id, client.ContainerStatsOptions{})
		if err != nil {
			return
		}
		var sample container.StatsResponse
		err = json.NewDecoder(res.Body).Decode(&sample)
		res.Body.Close()
		if err != nil || sample.Read.IsZero() {
			return
		}
		used += sample.CPUStats.CPUUsage.TotalUsage
		at = sample.Read
	}
	history := s.samples[key]
	total := int64(count) * quota
	next := history.next(strings.Join(ids, ":"), at, used, total, agentprotocol.CPUScale{Min: int64(b.Min) * quota, Max: int64(b.Max) * quota})
	s.samples[key] = history
	if count < b.Min {
		next = total + 1
	}
	if next == total {
		return
	}
	live, err := engine.ContainerInspect(ctx, key, client.ContainerInspectOptions{})
	if err != nil || live.Container.ID != c.ID {
		return
	}
	if next > total && count < b.Max {
		cfg := *c.Config
		cfg.Hostname = ""
		cfg.Image = ""
		cfg.Labels = maps.Clone(l)
		cfg.Labels[copyLabel] = key
		opts := client.ContainerCreateOptions{
			Name: copyName(key, count+1), Image: c.Image, Config: &cfg,
			HostConfig: &container.HostConfig{Resources: container.Resources{
				NanoCPUs: c.HostConfig.NanoCPUs, Memory: c.HostConfig.Memory,
			}},
			NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
				agentprotocol.ManagedIngressNetwork: {Aliases: []string{copyName(alias, count+1)}},
			}},
		}
		created, err := engine.ContainerCreate(ctx, opts)
		if err != nil {
			log.Warn("replica creation failed", "slot", key)
			return
		}
		if _, err = engine.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			return
		}
		count++
	} else if next < total && count > b.Min {
		if !e.routeReplicas(ctx, dep, names[:len(names)-1], false, false) || !removeCopies(ctx, engine, key, x, count-1) {
			return
		}
		count--
		s.ready[key] = count
	} else {
		return
	}
	history.changed = at
	history.streak = 0
	s.samples[key] = history
	log.Info("replica count changed", "slot", key, "count", count)
}
