package data

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

var chatKey = regexp.MustCompile("^[a-zA-Z0-9_-]{8,256}$")

func validChatEndpoint(kind biz.ChannelKind, u *url.URL) bool {
	if u.Port() != "443" || u.RawPath != "" || u.ForceQuery {
		return false
	}
	switch kind {
	case biz.ChannelKindFeishu:
		const prefix = "/open-apis/bot/v2/hook/"
		return u.Hostname() == "open.feishu.cn" && strings.HasPrefix(u.Path, prefix) && chatKey.MatchString(strings.TrimPrefix(u.Path, prefix)) && u.RawQuery == ""
	case biz.ChannelKindDingTalk:
		return u.Hostname() == "oapi.dingtalk.com" && u.Path == "/robot/send" && strings.HasPrefix(u.RawQuery, "access_token=") && chatKey.MatchString(strings.TrimPrefix(u.RawQuery, "access_token="))
	case biz.ChannelKindWeCom:
		return u.Hostname() == "qyapi.weixin.qq.com" && u.Path == "/cgi-bin/webhook/send" && strings.HasPrefix(u.RawQuery, "key=") && chatKey.MatchString(strings.TrimPrefix(u.RawQuery, "key="))
	}
	return false
}

func chatPayload(kind biz.ChannelKind, text string) ([]byte, error) {
	text = strings.NewReplacer("<", "＜", ">", "＞", "@", "＠").Replace(text)
	if len(text) > 2000 {
		return nil, fmt.Errorf("chat text too long")
	}
	if kind == biz.ChannelKindFeishu {
		return json.Marshal(map[string]any{"msg_type": "text", "content": map[string]string{"text": text}})
	}
	return json.Marshal(map[string]any{"msgtype": "text", "text": map[string]string{"content": text}})
}

func chatAccepted(kind biz.ChannelKind, r io.Reader) bool {
	data, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil || len(data) > 4096 {
		return false
	}
	var result struct {
		Code    *int `json:"code"`
		ErrCode *int `json:"errcode"`
	}
	if json.Unmarshal(data, &result) != nil {
		return false
	}
	code := result.ErrCode
	if kind == biz.ChannelKindFeishu {
		code = result.Code
	}
	return code != nil && *code == 0
}

func (s *WebhookSender) verifyChat(ctx context.Context, c biz.NotificationChannel, endpoint string, u *url.URL, authority string) (string, error) {
	if c.SigningSecretRef != "" {
		return "", biz.ErrNotificationVerificationFailed
	}
	body, err := chatPayload(c.Kind, "OwnDock 告警渠道测试 · "+c.Name)
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.execute(req, u, authority)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !chatAccepted(c.Kind, resp.Body) {
		return "", biz.ErrNotificationVerificationFailed
	}
	return s.binding(c.Kind, endpoint, nil), nil
}

func chatText(message biz.NotificationMessage) string {
	i := message.Incident
	label := "告警触发"
	if message.Event == biz.NotificationEventRecovered {
		label = "告警恢复"
	}
	severity := "提醒"
	if i.Severity == "critical" {
		severity = "严重"
	}
	lines := []string{fmt.Sprintf("OwnDock %s [%s] %s", label, severity, i.RuleName)}
	scope := []string{}
	for _, name := range []string{i.Presentation.ApplicationName, i.Presentation.EnvironmentName, i.Presentation.RuntimeTargetName} {
		if name != "" {
			scope = append(scope, name)
		}
	}
	if len(scope) > 0 {
		lines = append(lines, strings.Join(scope, " · "))
	}
	e := i.Evidence
	if e.DataStatus.Valid() {
		lines = append(lines, "触发原因：监控数据缺失")
	} else if e.Metric == biz.MetricErrorRate {
		lines = append(lines, fmt.Sprintf("触发时错误率 %.2f%% · 阈值 %.2f%%", 100*e.Observed, 100*e.Threshold))
	} else if e.Metric == biz.MetricLatencyP95 {
		lines = append(lines, fmt.Sprintf("触发时 P95 %.1f ms · 阈值 %.1f ms", e.Observed, e.Threshold))
	} else if e.Metric != "" {
		lines = append(lines, fmt.Sprintf("%s · 触发值 %.4g · 阈值 %.4g", e.Metric, e.Observed, e.Threshold))
	}
	if i.ID != "" {
		lines = append(lines, "事件 "+i.ID)
	}
	return strings.Join(lines, "\n")
}
