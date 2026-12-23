package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	identitybiz "github.com/owndock/owndock/internal/modules/identity/biz"
	identitydata "github.com/owndock/owndock/internal/modules/identity/data"
	platformaudit "github.com/owndock/owndock/internal/platform/audit"
	platformconfig "github.com/owndock/owndock/internal/platform/config"
	"github.com/owndock/owndock/internal/platform/id"
	"github.com/owndock/owndock/internal/platform/migration"
	platformmongo "github.com/owndock/owndock/internal/platform/mongo"
)

type ownerRecoveryResult struct {
	ResetURL  string    `json:"reset_url"`
	ExpiresAt time.Time `json:"expires_at"`
	UserID    string    `json:"user_id"`
	Notice    string    `json:"notice"`
}

func runOwnerRecovery(arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet(serviceName+" recover-owner", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configPath, email, webOrigin string
	flags.StringVar(&configPath, "conf", "configs/config.yaml", "configuration file or directory")
	flags.StringVar(&email, "email", "", "email address of the Organization Owner")
	flags.StringVar(&webOrigin, "web-origin", "", "canonical OwnDock Web origin")
	if err := flags.Parse(arguments); err != nil {
		return fmt.Errorf("parse recover-owner flags: %w", err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected recover-owner arguments: %v", flags.Args())
	}
	if strings.TrimSpace(email) == "" {
		return fmt.Errorf("recover-owner requires -email")
	}
	canonicalOrigin, err := canonicalRecoveryOrigin(webOrigin)
	if err != nil {
		return err
	}

	cfg, err := platformconfig.Load(configPath)
	if err != nil {
		return err
	}
	if !cfg.Product.Enabled || !cfg.Database.Mongo.Enabled {
		return fmt.Errorf("recover-owner requires product and MongoDB to be enabled")
	}
	resetTTL, err := cfg.Security.PasswordResetTTLDuration()
	if err != nil {
		return fmt.Errorf("parse password reset TTL: %w", err)
	}
	client, err := platformmongo.Open(context.Background(), cfg.Database.Mongo)
	if err != nil {
		return fmt.Errorf("open MongoDB: %w", err)
	}
	defer func() {
		closeContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.Close(closeContext)
	}()
	instanceID, err := id.New()
	if err != nil {
		return fmt.Errorf("create recovery instance ID: %w", err)
	}
	if err := migration.NewRunner(client.Database(), "owner-recovery-"+instanceID).
		Run(context.Background(), migration.Default()); err != nil {
		return fmt.Errorf("run MongoDB migrations: %w", err)
	}
	repository := identitydata.NewMongoRepository(client.Database())
	useCase := identitybiz.NewUseCase(
		repository,
		client,
		platformaudit.NewMongoStore(client.Database()),
		nil,
		identitydata.SessionTokens{},
		id.New,
		time.Now,
		0,
	).WithPasswordResetPolicy(repository, resetTTL)
	requestID, err := id.New()
	if err != nil {
		return fmt.Errorf("create recovery request ID: %w", err)
	}
	operationTimeout, err := cfg.Database.Mongo.OperationTimeoutDuration()
	if err != nil {
		return fmt.Errorf("parse MongoDB operation timeout: %w", err)
	}
	operationContext, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	credential, err := useCase.CreateOperatorPasswordReset(
		operationContext, email, requestID,
	)
	if err != nil {
		return fmt.Errorf("issue Owner password reset: %w", err)
	}
	result := ownerRecoveryResult{
		ResetURL:  recoveryURL(canonicalOrigin, credential.Token),
		ExpiresAt: credential.Reset.ExpiresAt,
		UserID:    credential.Reset.UserID,
		Notice:    "This one-time link is shown only now. Transfer it through an approved secret channel.",
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("write Owner recovery result: %w", err)
	}
	return nil
}

func canonicalRecoveryOrigin(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("web-origin must be a canonical HTTPS origin")
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Host)
	if scheme != "https" {
		hostname := strings.ToLower(parsed.Hostname())
		address := net.ParseIP(hostname)
		if scheme != "http" || (hostname != "localhost" && (address == nil || !address.IsLoopback())) {
			return "", fmt.Errorf("web-origin must use HTTPS (loopback HTTP is allowed for development)")
		}
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("web-origin has an invalid port")
		}
	}
	return scheme + "://" + host, nil
}

func recoveryURL(origin, token string) string {
	return origin + "/reset-password#token=" + url.QueryEscape(token)
}
