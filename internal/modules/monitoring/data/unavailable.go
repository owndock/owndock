package data

import (
	"context"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
)

// UnavailableReader keeps the product query contract truthful until an
// installation configures a tenant-safe metrics store. Operational Prometheus
// metrics are intentionally not reused as product telemetry.
type UnavailableReader struct{}

func (UnavailableReader) Query(
	context.Context,
	string,
	[]string,
	biz.Query,
) (biz.Result, error) {
	return biz.Result{
		Status:             biz.StatusUnavailable,
		AvailabilityReason: "telemetry_provider_unavailable",
	}, nil
}

func (UnavailableReader) QueryAvailability(
	context.Context,
	string,
	[]string,
	biz.Query,
) (biz.AvailabilityResult, error) {
	return biz.AvailabilityResult{
		Status:             biz.StatusUnavailable,
		AvailabilityReason: "telemetry_provider_unavailable",
	}, nil
}

func (UnavailableReader) QueryLatency(
	context.Context,
	string,
	[]string,
	biz.Query,
	uint64,
) (biz.LatencyResult, error) {
	return biz.LatencyResult{
		Status:             biz.StatusUnavailable,
		AvailabilityReason: "telemetry_provider_unavailable",
	}, nil
}
