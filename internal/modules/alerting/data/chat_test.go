package data

import (
	"github.com/owndock/owndock/internal/modules/alerting/biz"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestChatVerificationAndDelivery(t *testing.T) {
	for _, tc := range []struct {
		k                      biz.ChannelKind
		endpoint, reply, field string
	}{
		{biz.ChannelKindFeishu, "https://open.feishu.cn/open-apis/bot/v2/hook/sample-secret", `{"code":0}`, "msg_type"},
		{biz.ChannelKindDingTalk, "https://oapi.dingtalk.com/robot/send?access_token=sample-secret", `{"errcode":0}`, "msgtype"},
		{biz.ChannelKindWeCom, "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=sample-secret", `{"errcode":0}`, "msgtype"},
	} {
		t.Run(string(tc.k), func(t *testing.T) {
			sender, e := NewWebhookSender(notificationSecretResolverStub{endpoint: tc.endpoint}, []byte(strings.Repeat("k", 32)))
			if e != nil {
				t.Fatal(e)
			}
			reply := tc.reply
			sender.do = func(req *http.Request, u *url.URL, authority string) (*http.Response, error) {
				b, _ := io.ReadAll(req.Body)
				text := string(b)
				if req.Method != "POST" || !strings.Contains(text, tc.field) || !strings.Contains(text, "OwnDock") || strings.Contains(text, "@all") {
					t.Fatal(text)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
			}
			c := biz.NotificationChannel{ID: "robot", ProjectID: "p", Kind: tc.k, Name: "Test", EndpointRef: "secret://robot"}
			c.VerificationBinding, e = sender.Verify(t.Context(), c)
			if e != nil {
				t.Fatal(e)
			}
			m := biz.NotificationMessage{Channel: c, EventID: "event", Event: biz.NotificationEventOpened, Incident: biz.Incident{ID: "i", RuleName: "@all"}}
			for _, event := range []biz.NotificationEventKind{biz.NotificationEventOpened, biz.NotificationEventRecovered} {
				m.Event = event
				if r := sender.Send(t.Context(), m); r.ErrorCode != "" {
					t.Fatal(r)
				}
			}
			for _, reply = range []string{"{}", `{"code":1,"errcode":1}`, "invalid"} {
				if r := sender.Send(t.Context(), m); r.ErrorCode == "" {
					t.Fatal("provider rejection ignored")
				}
			}
			if _, _, e := validateNotificationURL(tc.k, tc.endpoint+"&other=value"); e == nil {
				t.Fatal("unexpected query accepted")
			}
		})
	}
}
