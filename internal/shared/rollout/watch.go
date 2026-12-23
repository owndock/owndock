package rollout

import "time"

type Sample struct {
	Host     string  `json:"host" bson:"host"`
	Requests float64 `json:"requests" bson:"requests"`
	ErrorBPS float64 `json:"error_bps" bson:"error_bps"`
	P95MS    float64 `json:"p95_ms" bson:"p95_ms"`
}
type Report struct {
	State      string    `json:"state" bson:"state"`
	Checked    time.Time `json:"checked" bson:"checked"`
	Reason     string    `json:"reason,omitempty" bson:"reason,omitempty"`
	PreviousID string    `json:"previous_id,omitempty" bson:"previous_id,omitempty"`
	RollbackID string    `json:"rollback_id,omitempty" bson:"rollback_id,omitempty"`
	Current    []Sample  `json:"current,omitempty" bson:"current,omitempty"`
	Previous   []Sample  `json:"previous,omitempty" bson:"previous,omitempty"`
}

func Evaluate(samples []Sample, p Policy) error {
	if len(samples) == 0 {
		return ErrRolloutSamples
	}
	for _, s := range samples {
		if s.Requests < float64(p.Minimum) {
			return ErrRolloutSamples
		}
	}
	for _, s := range samples {
		if p.ErrorBPS > 0 && s.ErrorBPS > float64(p.ErrorBPS) {
			return ErrRolloutErrors
		}
		if p.P95MS > 0 && s.P95MS > float64(p.P95MS) {
			return ErrRolloutLatency
		}
	}
	return nil
}
