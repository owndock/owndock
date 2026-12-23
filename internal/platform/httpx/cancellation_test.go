package httpx

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestErrorResponseAfterDisconnect(t *testing.T) {
	for _, status := range []int{401, 500, 503} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		expired, stop := context.WithDeadline(context.Background(), time.Unix(1, 0))
		for _, c := range []context.Context{context.Background(), ctx, expired} {
			r := httptest.NewRequest("GET", "/api/v1/audit-events", nil).WithContext(c)
			w := httptest.NewRecorder()
			ErrorRequest(w, r, status, "internal_error")
			if c.Err() == context.Canceled {
				if w.Code != 499 || w.Body.Len() != 0 {
					t.Errorf("disconnected: %d %q", w.Code, w.Body.String())
				}
			} else if w.Code != status || w.Body.Len() == 0 {
				t.Errorf("expected %d with body, got %d %q", status, w.Code, w.Body.String())
			}
		}
		stop()
	}
}
