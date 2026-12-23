package data

import (
	"testing"

	"github.com/owndock/owndock/internal/modules/slo/biz"
)

func TestObjectiveDocumentPreservesLatencyIndicator(t *testing.T) {
	item := biz.Objective{ID: "slo-1", Indicator: biz.IndicatorLatency, LatencyThresholdMS: 500}
	roundTrip := documentFromDomain(item).domain()
	if roundTrip.Indicator != biz.IndicatorLatency || roundTrip.LatencyThresholdMS != 500 {
		t.Fatalf("round trip = %+v", roundTrip)
	}
}
