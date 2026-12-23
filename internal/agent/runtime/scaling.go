package agentruntime

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

type cpuScaling struct {
	mu      sync.Mutex
	path    string
	rules   map[string]agentprotocol.ContainerControl
	samples map[string]cpuSample
	ready   map[string]int
}
type cpuSample struct {
	id          string
	at, changed time.Time
	used        uint64
	streak      int
	quota       int64
}

func (s *cpuSample) next(id string, at time.Time, used uint64, quota int64, b agentprotocol.CPUScale) int64 {
	elapsed := at.Sub(s.at)
	prev := s.used
	reset := id != s.id || used < prev || elapsed < time.Second || elapsed > time.Minute || quota != s.quota
	s.at, s.used, s.id, s.quota = at, used, id, quota
	if reset || quota <= 0 || at.Sub(s.changed) < 2*time.Minute {
		s.streak = 0
		return quota
	}
	load := float64(used-prev) * 1000 / float64(elapsed) / float64(quota)
	switch {
	case quota < b.Min || quota > b.Max:
		return min(b.Max, max(b.Min, quota))
	case load >= 0.8:
		s.streak = max(s.streak, 0) + 1
	case load < 0.3:
		s.streak = min(s.streak, 0) - 1
	default:
		s.streak = 0
	}
	step := max(int64(10), quota/4)
	if s.streak >= 3 {
		return min(b.Max, quota+step)
	}
	if s.streak <= -6 {
		return max(b.Min, quota-step)
	}
	return quota
}
func (s *cpuScaling) configure(key string, x agentprotocol.ContainerControl) bool {
	if s.path == "" {
		return false
	}
	rules := maps.Clone(s.rules)
	if x.Task.Scale == nil && x.Task.Replicas == nil {
		delete(rules, key)
	} else {
		rules[key] = x
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return false
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), "cpu-*.tmp")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if f.Close() != nil || err != nil || os.Rename(f.Name(), s.path) != nil {
		return false
	}
	s.rules = rules
	delete(s.samples, key)
	delete(s.ready, key)
	return true
}

func (e *DockerExecutor) StartCPUScaling(ctx context.Context, dir, org, host string, log *slog.Logger) error {
	if err := e.transfers.restore(dir, org, host); err != nil {
		return err
	}
	s := &e.scaling
	s.path = filepath.Join(dir, "cpu-scaling.json")
	s.rules = make(map[string]agentprotocol.ContainerControl)
	s.ready = make(map[string]int)
	s.samples = make(map[string]cpuSample)
	data, err := os.ReadFile(s.path)
	if err == nil {
		if err = json.Unmarshal(data, &s.rules); err != nil || s.rules == nil {
			return errors.New("invalid CPU scaling state")
		}
		for _, x := range s.rules {
			if x.OrganizationID != org || x.ManagedHostID != host || x.Task == nil || (x.Task.Scale == nil && x.Task.Replicas == nil) || !x.Task.Valid(x.Action) {
				return errors.New("invalid CPU policy")
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	go func() {
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		defer e.transfers.shutdown()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				e.transfers.mu.Lock()
				e.transfers.purgeReceipts(time.Now())
				e.transfers.mu.Unlock()
				s.mu.Lock()
				rules := maps.Clone(s.rules)
				s.mu.Unlock()
				for name, x := range rules {
					if ctx.Err() != nil {
						return
					}
					timeout, cancel := context.WithTimeout(ctx, 4*time.Second)
					if x.Task.Replicas != nil {
						e.reconcileReplicas(timeout, name, x, log)
					} else {
						e.scaleOnce(timeout, name, x, log)
					}
					cancel()
				}
			}
		}
	}()
	return nil
}

type statsEngine interface {
	ContainerStats(context.Context, string, client.ContainerStatsOptions) (client.ContainerStatsResult, error)
	ContainerUpdate(context.Context, string, client.ContainerUpdateOptions) (client.ContainerUpdateResult, error)
}

func (e *DockerExecutor) scaleOnce(ctx context.Context, name string, x agentprotocol.ContainerControl, log *slog.Logger) {
	engine, err := e.newDeploymentEngine(e.socketPath)
	if err != nil {
		return
	}
	defer engine.Close()
	ctl, ok := engine.(statsEngine)
	if !ok {
		return
	}
	r, err := engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	c := r.Container
	if err != nil || c.Config == nil || c.HostConfig == nil || c.State == nil || !c.State.Running || c.State.Paused || c.State.Restarting {
		return
	}
	l := c.Config.Labels
	expected, err := runtimeidentity.ContainerName(x.ProjectID, l[applicationLabel], l[environmentLabel], x.RuntimeTargetID)
	if err != nil || name != expected || strings.TrimPrefix(c.Name, "/") != name || l[deploymentLabel] == "" || l[projectLabel] != x.ProjectID || l[organizationLabel] != x.OrganizationID || l[managedHostLabel] != x.ManagedHostID || l[runtimeTargetLabel] != x.RuntimeTargetID {
		return
	}
	stats, err := ctl.ContainerStats(ctx, c.ID, client.ContainerStatsOptions{})
	if err != nil {
		return
	}
	defer stats.Body.Close()
	var sample container.StatsResponse
	if json.NewDecoder(stats.Body).Decode(&sample) != nil || sample.Read.IsZero() {
		return
	}
	s := &e.scaling
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rules[name].Task != x.Task {
		return
	}
	history := s.samples[name]
	quota := c.HostConfig.NanoCPUs / 1000000
	next := history.next(c.ID, sample.Read, sample.CPUStats.CPUUsage.TotalUsage, quota, *x.Task.Scale)
	s.samples[name] = history
	if next == quota {
		return
	}
	live, err := engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil || live.Container.ID != c.ID || live.Container.HostConfig == nil || live.Container.HostConfig.NanoCPUs != c.HostConfig.NanoCPUs {
		return
	}
	_, err = ctl.ContainerUpdate(ctx, c.ID, client.ContainerUpdateOptions{Resources: &container.Resources{NanoCPUs: next * 1000000}})
	if err != nil {
		log.Warn("CPU scaling failed", "slot", name)
		return
	}
	history.changed = sample.Read
	history.streak = 0
	s.samples[name] = history
	log.Info("CPU quota changed", "slot", name, "old_milli", quota, "new_milli", next)
}
