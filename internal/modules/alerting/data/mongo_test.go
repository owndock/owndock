package data

import (
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

func TestSLOBurnRateRuleAndEvidenceDocumentRoundTrip(t *testing.T) {
	rule := biz.Rule{ID: "rule-1", Metric: biz.MetricSLOBurnRate, NoDataState: biz.NoDataAlerting, SLOBurnRate: &biz.SLOBurnRateCondition{
		SLOID: "slo-1", ShortWindow: 30 * time.Minute, LongWindow: 6 * time.Hour,
	}}
	roundTripRule := ruleDocumentFromDomain(rule).domain()
	if roundTripRule.SLOBurnRate == nil || roundTripRule.SLOBurnRate.SLOID != "slo-1" ||
		roundTripRule.SLOBurnRate.ShortWindow != 30*time.Minute || roundTripRule.SLOBurnRate.LongWindow != 6*time.Hour ||
		roundTripRule.NoDataState != biz.NoDataAlerting {
		t.Fatalf("rule round trip = %#v", roundTripRule)
	}

	evidence := biz.Evidence{Metric: biz.MetricSLOBurnRate, DataStatus: biz.EvidenceNoData, SLOBurnRate: &biz.SLOBurnRateEvidence{
		SLOID: "slo-1", ShortWindow: 30 * time.Minute, LongWindow: 6 * time.Hour, ShortBurnRate: 7, LongBurnRate: 6,
	}}
	roundTripEvidence := evidenceDocumentFromDomain(evidence).domain()
	if roundTripEvidence.SLOBurnRate == nil || roundTripEvidence.SLOBurnRate.ShortBurnRate != 7 ||
		roundTripEvidence.SLOBurnRate.LongBurnRate != 6 || roundTripEvidence.DataStatus != biz.EvidenceNoData {
		t.Fatalf("evidence round trip = %#v", roundTripEvidence)
	}
}
