package data

import (
	"context"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"math"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/owndock/owndock/internal/shared/rollout"
)

func (r *PrometheusReader) CheckRollout(ctx context.Context, org, hostID, deployment string, hosts []string, until time.Time, p rollout.Policy) error {
	stats, err := r.ReadRollout(ctx, org, hostID, deployment, hosts, until, p)
	if err != nil {
		return err
	}
	return rollout.Evaluate(stats, p)
}

func (r *PrometheusReader) ReadRollout(ctx context.Context, org, hostID, deployment string, hosts []string, until time.Time, p rollout.Policy) ([]rollout.Sample, error) {
	alias, err := agentprotocol.DeploymentBackendAlias(deployment)
	if err != nil {
		return nil, rollout.ErrRolloutSamples
	}

	if r == nil || !p.Monitored() || !p.Valid(rollout.Canary) && !p.Valid(rollout.BlueGreen) || org == "" || hostID == "" || len(hosts) == 0 || len(hosts) > 128 {
		return nil, rollout.ErrRolloutSamples
	}
	routes := make([]RouteMetricIdentity, 0, len(hosts))
	for _, host := range hosts {
		if host == "" {
			return nil, rollout.ErrRolloutSamples
		}
		routes = append(routes, RouteMetricIdentity{Hostname: host, ManagedHostID: hostID})
	}
	sel := strings.Replace(ingressPrometheusSelector(org, routes), `server="managed"`, `server="`+alias+`"`, 1)
	duration := time.Duration(p.Seconds) * time.Second
	win := "[" + promDuration(duration) + "]"
	counter := "caddy_http_request_duration_seconds_count"
	total := "sum by (host) (increase(" + counter + sel + win + "))"
	failures := "sum by (host) (increase(" + counter + addMatcher(sel, `code=~"5.."`) + win + "))"
	latency := "histogram_quantile(0.95,sum by (host,le) (increase(caddy_http_request_duration_seconds_bucket" + sel + win + "))) * 1000"
	expressions := []string{total, "time() - max by (host) (timestamp(" + counter + sel + "))"}
	if p.ErrorBPS > 0 {
		expressions = append(expressions, "10000 * (("+failures+") or on(host) (0 * "+total+")) / "+total)
	}
	if p.P95MS > 0 {
		expressions = append(expressions, latency)
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	until = until.Truncate(time.Millisecond)
	data, err := r.queryExactApplicationCounts(ctx, expressions, biz.Query{To: until, Step: duration}, duration)
	if err != nil {
		return nil, rollout.ErrRolloutSamples
	}
	if len(data) != len(expressions) {
		return nil, rollout.ErrRolloutSamples
	}
	stats := make([]rollout.Sample, len(hosts))
	for i, series := range data {
		values := map[string]float64{}
		for _, s := range series {
			pts, ok := prometheusPoints(s)
			if !ok || !pts[len(pts)-1].Timestamp.Equal(until) {
				return nil, rollout.ErrRolloutSamples
			}
			v := pts[len(pts)-1].Value
			host := s.Metric["host"]
			if _, dup := values[host]; dup || v < 0 {
				return nil, rollout.ErrRolloutSamples
			}
			values[host] = v
		}
		for j, h := range hosts {
			v, ok := values[h]
			if !ok {
				return nil, rollout.ErrRolloutSamples
			}
			switch {
			case i == 0:
				stats[j].Host = h
				stats[j].Requests = math.Floor(v)
			case i == 1:
				if v > math.Min(30, float64(p.Seconds)/2) {
					return nil, rollout.ErrRolloutSamples
				}
			case i == 2 && p.ErrorBPS > 0:
				stats[j].ErrorBPS = v
			default:
				stats[j].P95MS = v
			}
		}
	}
	return stats, nil
}
