package data

import (
	"context"

	"github.com/owndock/owndock/internal/modules/traces/biz"
)

type UnavailableReader struct{}

func (UnavailableReader) Search(context.Context, string, biz.Query) (biz.SearchResult, error) {
	return biz.SearchResult{Status: biz.StatusUnavailable, AvailabilityReason: "trace_provider_not_configured"}, nil
}

func (UnavailableReader) Get(context.Context, string, biz.DetailQuery) (biz.Detail, error) {
	return biz.Detail{}, biz.ErrUnavailable
}
