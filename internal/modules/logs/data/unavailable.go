package data

import (
	"context"

	"github.com/owndock/owndock/internal/modules/logs/biz"
)

type UnavailableReader struct{}

func (UnavailableReader) Query(context.Context, string, []string, biz.Query) (biz.Result, error) {
	return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "log_provider_unavailable"}, nil
}
