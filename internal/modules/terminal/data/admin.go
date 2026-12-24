package data

import (
	"net"
	"os"
	"strings"

	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
)

type AdminTargets struct{}

func (AdminTargets) AdminTarget(org, host string) (biz.Target, error) {
	// Only operator-provisioned endpoints. No part of the SSH destination comes from the browser.
	prefix := "OWNDOCK_ADMIN_SSH_" + org + "_" + host + "_"
	addr, pin := os.Getenv(prefix+"ADDRESS"), os.Getenv(prefix+"HOST_KEY_SHA256")
	name, port, err := net.SplitHostPort(addr)
	if err != nil || name == "" || port == "" || !strings.HasPrefix(pin, "SHA256:") || os.Getenv(prefix+"PRIVATE_KEY_PEM") == "" {
		return biz.Target{}, biz.ErrTargetUnavailable
	}
	return biz.Target{OrganizationID: org, ManagedHostID: host, Kind: biz.KindAdmin, ConnectionMode: runtimeaccess.ModeDirectDocker, SSHAddress: addr, SSHHostKeySHA256: pin, SSHUser: "root"}, nil
}

func (a AdminTargets) Configured(org, host string) bool {
	_, err := a.AdminTarget(org, host)
	return err == nil
}
