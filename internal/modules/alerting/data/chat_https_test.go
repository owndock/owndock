package data

import (
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

// Exercise the actual HTTP encoding and response handling against a private TLS
// receiver. Only the test transport changes the destination.
func TestChatHTTPSLifecycle(t *testing.T) {
	for _, tc := range []struct {
		kind          biz.ChannelKind
		endpoint, ack string
	}{
		{biz.ChannelKindFeishu, "https://open.feishu.cn/open-apis/bot/v2/hook/test-only", `{"code":0}`},
		{biz.ChannelKindDingTalk, "https://oapi.dingtalk.com/robot/send?access_token=test-only", `{"errcode":0}`},
		{biz.ChannelKindWeCom, "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-only", `{"errcode":0}`},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			messages := make(chan string, 5)
			statuses := make(chan int, 5)
			for _, code := range []int{200, 429, 503, 200, 200} {
				statuses <- code
			}
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.TLS == nil || r.Header.Get("Content-Type") != "application/json" {
					t.Error("invalid HTTPS request")
				}
				body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
				messages <- string(body)
				w.WriteHeader(<-statuses)
				fmt.Fprint(w, tc.ack)
			}))
			defer receiver.Close()
			dst, _ := url.Parse(receiver.URL)
			s, err := NewWebhookSender(notificationSecretResolverStub{endpoint: tc.endpoint}, []byte(strings.Repeat("x", 32)))
			if err != nil {
				t.Fatal(err)
			}
			s.do = func(req *http.Request, _ *url.URL, _ string) (*http.Response, error) {
				req.URL.Host = dst.Host
				req.Host = dst.Host
				return receiver.Client().Do(req)
			}
			c := biz.NotificationChannel{ID: "local", Kind: tc.kind, Name: "QA", ProjectID: "test", EndpointRef: "secret://robot"}
			c.VerificationBinding, err = s.Verify(t.Context(), c)
			if err != nil || !strings.Contains(<-messages, "渠道测试") {
				t.Fatal("verification failed", err)
			}
			m := biz.NotificationMessage{Channel: c, EventID: "qa", Event: biz.NotificationEventOpened, Incident: biz.Incident{ID: "incident", RuleName: "QA"}}
			for _, code := range []int{429, 503, 200, 200} {
				result := s.Send(t.Context(), m)
				if result.HTTPStatus != code || result.Retryable != (code != 200) || (result.ErrorCode == "") != (code == 200) {
					t.Fatal(result)
				}
				label := "告警触发"
				if m.Event == biz.NotificationEventRecovered {
					label = "告警恢复"
				}
				if !strings.Contains(<-messages, label) {
					t.Fatal("wrong lifecycle message")
				}
				if code == 200 {
					m.Event = biz.NotificationEventRecovered
					m.EventID = "qa-recovery"
				}
			}
		})
	}
}

// Explicit opt-in for a designated test robot. Never use production recipients.
func TestChatRobotSandboxIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_CHAT_SANDBOX_SEND") != "verify-open-recover" {
		t.Skip("requires an authorized test robot")
	}
	kind := biz.ChannelKind(os.Getenv("OWNDOCK_CHAT_SANDBOX_KIND"))
	if !kind.ChatRobot() {
		t.Fatal("select a supported chat robot")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := NewWebhookSender(NewEnvironmentNotificationSecretResolver(), key)
	if err != nil {
		t.Fatal(err)
	}
	c := biz.NotificationChannel{ID: "qa", Name: "测试群演练", Kind: kind, ProjectID: "qa", EndpointRef: "secret://chat-sandbox"}
	c.VerificationBinding, err = s.Verify(t.Context(), c)
	if err != nil {
		t.Fatal("test channel verification failed")
	}
	for _, event := range []biz.NotificationEventKind{biz.NotificationEventOpened, biz.NotificationEventRecovered} {
		result := s.Send(t.Context(), biz.NotificationMessage{Channel: c, Event: event, EventID: string(event), Incident: biz.Incident{ID: "qa", ProjectID: "qa", RuleName: "测试消息，无需处理", Severity: "warning"}})
		if result.ErrorCode != "" {
			t.Fatalf("%s rejected: HTTP %d %s", event, result.HTTPStatus, result.ErrorCode)
		}
	}
}

func TestChatTextShowsIncidentScopeAndOriginalRate(t *testing.T) {
	m := biz.NotificationMessage{Event: biz.NotificationEventRecovered, Incident: biz.Incident{ID: "id", RuleName: "QA", Presentation: biz.ScopePresentation{ApplicationName: "api", EnvironmentName: "dev"}, Evidence: biz.Evidence{Metric: biz.MetricErrorRate, Observed: .9783, Threshold: .05}}}
	text := chatText(m)
	for _, part := range []string{"告警恢复", "api · dev", "触发时错误率 97.83%", "阈值 5.00%"} {
		if !strings.Contains(text, part) {
			t.Fatal(text)
		}
	}
	m.Incident.Evidence.DataStatus = biz.EvidenceNoData
	if strings.Contains(chatText(m), "%") {
		t.Fatal("missing data must not report an observed rate")
	}
}
