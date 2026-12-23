package data

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

var errSMTPConfigurationUnavailable = errors.New("alert SMTP configuration is unavailable")

const maximumSMTPSecretBytes = 4096

type smtpConfiguration struct {
	Address  string
	Host     string
	From     string
	Username string
	Password []byte
	TLSMode  string
}

func (c smtpConfiguration) identity() string {
	return strings.Join([]string{c.Address, c.Host, c.From, c.Username, c.TLSMode}, "\x00")
}

func environmentSMTPConfiguration(ctx context.Context) (smtpConfiguration, error) {
	if err := ctx.Err(); err != nil {
		return smtpConfiguration{}, err
	}
	configuration := smtpConfiguration{
		Address:  strings.TrimSpace(os.Getenv("OWNDOCK_ALERT_SMTP_ADDRESS")),
		From:     strings.TrimSpace(os.Getenv("OWNDOCK_ALERT_SMTP_FROM")),
		Username: strings.TrimSpace(os.Getenv("OWNDOCK_ALERT_SMTP_USERNAME")),
		TLSMode:  strings.TrimSpace(os.Getenv("OWNDOCK_ALERT_SMTP_TLS_MODE")),
	}
	if configuration.TLSMode == "" {
		configuration.TLSMode = "starttls"
	}
	host, port, err := net.SplitHostPort(configuration.Address)
	if err != nil || host == "" || strings.HasSuffix(host, ".") || len(host) > 253 ||
		(configuration.TLSMode != "starttls" && configuration.TLSMode != "implicit") {
		return smtpConfiguration{}, errSMTPConfigurationUnavailable
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return smtpConfiguration{}, errSMTPConfigurationUnavailable
	}
	configuration.Host = host
	if _, err := validateEmailAddress(configuration.From); err != nil {
		return smtpConfiguration{}, errSMTPConfigurationUnavailable
	}
	passwordFile := strings.TrimSpace(os.Getenv("OWNDOCK_ALERT_SMTP_PASSWORD_FILE"))
	if (configuration.Username == "") != (passwordFile == "") || strings.ContainsAny(configuration.Username, "\r\n\x00") {
		return smtpConfiguration{}, errSMTPConfigurationUnavailable
	}
	if passwordFile != "" {
		password, err := readSMTPSecret(passwordFile)
		if err != nil {
			return smtpConfiguration{}, errSMTPConfigurationUnavailable
		}
		configuration.Password = password
	}
	return configuration, nil
}

func readSMTPSecret(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximumSMTPSecretBytes {
		return nil, errSMTPConfigurationUnavailable
	}
	value, err := io.ReadAll(io.LimitReader(file, maximumSMTPSecretBytes+1))
	if err != nil || len(value) == 0 || len(value) > maximumSMTPSecretBytes {
		return nil, errSMTPConfigurationUnavailable
	}
	value = []byte(strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"))
	if len(value) == 0 || strings.ContainsAny(string(value), "\r\n\x00") {
		clear(value)
		return nil, errSMTPConfigurationUnavailable
	}
	return value, nil
}

func validateEmailAddress(value string) (string, error) {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 254 || strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("invalid email address")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Name != "" || address.Address != value || !strings.Contains(value, "@") {
		return "", errors.New("invalid email address")
	}
	return value, nil
}

func sendSMTPMessage(ctx context.Context, configuration smtpConfiguration, recipient, subject, body string) error {
	if _, err := validateEmailAddress(recipient); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsConfiguration := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: configuration.Host}
	var connection net.Conn
	var err error
	if configuration.TLSMode == "implicit" {
		connection, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfiguration}).DialContext(ctx, "tcp", configuration.Address)
	} else {
		connection, err = dialer.DialContext(ctx, "tcp", configuration.Address)
	}
	if err != nil {
		return err
	}
	defer connection.Close()
	deadline := time.Now().Add(10 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return err
	}
	client, err := smtp.NewClient(connection, configuration.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if configuration.TLSMode == "starttls" {
		if supported, _ := client.Extension("STARTTLS"); !supported {
			return errors.New("SMTP server does not support STARTTLS")
		}
		if err := client.StartTLS(tlsConfiguration); err != nil {
			return err
		}
	}
	if configuration.Username != "" {
		if supported, _ := client.Extension("AUTH"); !supported {
			return errors.New("SMTP server does not support authentication")
		}
		if err := client.Auth(smtp.PlainAuth("", configuration.Username, string(configuration.Password), configuration.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(configuration.From); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	data, err := client.Data()
	if err != nil {
		return err
	}
	message := buildEmailMessage(configuration.From, recipient, subject, body)
	if _, err := io.Copy(data, strings.NewReader(message)); err != nil {
		_ = data.Close()
		return err
	}
	// A successful DATA close is the SMTP acceptance boundary. QUIT is only
	// session cleanup: retrying after a peer closes immediately after accepting
	// the message would create duplicate alert email.
	if err := data.Close(); err != nil {
		return err
	}
	_ = client.Quit()
	return nil
}

func buildEmailMessage(from, recipient, subject, body string) string {
	safeSubject := singleLine(subject, 180)
	normalizedBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\n", "\r\n")
	var output strings.Builder
	writer := bufio.NewWriter(&output)
	_, _ = fmt.Fprintf(writer, "From: %s\r\nTo: %s\r\nDate: %s\r\n", from, recipient, time.Now().UTC().Format(time.RFC1123Z))
	_, _ = fmt.Fprintf(writer, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", safeSubject))
	_, _ = writer.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	_, _ = writer.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		_, _ = writer.WriteString("\r\n")
	}
	_ = writer.Flush()
	return output.String()
}

func emailNotification(message biz.NotificationMessage) (string, string) {
	incident := message.Incident
	subject := fmt.Sprintf("[OwnDock] %s alert %s: %s", strings.ToUpper(string(incident.Severity)), string(message.Event), singleLine(incident.RuleName, 100))
	lines := []string{
		"OwnDock alert " + strings.ToUpper(string(message.Event)),
		"Rule: " + singleLine(incident.RuleName, 300),
		"Severity: " + strings.ToUpper(string(incident.Severity)),
		"Status: " + string(incident.Status),
		notificationEvidenceText(incident.Evidence),
		"Project: " + singleLine(incident.ProjectID, 300),
		"Incident: " + singleLine(incident.ID, 300),
	}
	if incident.Scope.ApplicationID != "" {
		lines = append(lines, "Application: "+singleLine(incident.Scope.ApplicationID, 300))
	}
	if incident.Scope.EnvironmentID != "" {
		lines = append(lines, "Environment: "+singleLine(incident.Scope.EnvironmentID, 300))
	}
	if incident.Evidence.SLOBurnRate != nil {
		evidence := incident.Evidence.SLOBurnRate
		lines = append(lines, fmt.Sprintf("SLO burn: %s=%s×, %s=%s×",
			biz.FormatSLOBurnWindow(evidence.ShortWindow), strconv.FormatFloat(evidence.ShortBurnRate, 'g', -1, 64),
			biz.FormatSLOBurnWindow(evidence.LongWindow), strconv.FormatFloat(evidence.LongBurnRate, 'g', -1, 64)))
	}
	return subject, strings.Join(lines, "\n")
}

func singleLine(value string, maximum int) string {
	value = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, strings.TrimSpace(value))
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > maximum {
		value = value[:maximum]
	}
	return value
}

func retryableSMTPError(err error) bool {
	var protocolError *textproto.Error
	if errors.As(err, &protocolError) {
		return protocolError.Code >= 400 && protocolError.Code < 500
	}
	return true
}
