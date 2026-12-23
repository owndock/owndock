package agentruntime

import (
	"context"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

type resourceEngine interface {
	NetworkInspect(context.Context, string, client.NetworkInspectOptions) (client.NetworkInspectResult, error)
	NetworkCreate(context.Context, string, client.NetworkCreateOptions) (client.NetworkCreateResult, error)
	NetworkRemove(context.Context, string, client.NetworkRemoveOptions) (client.NetworkRemoveResult, error)
	NetworkConnect(context.Context, string, client.NetworkConnectOptions) (client.NetworkConnectResult, error)
	NetworkDisconnect(context.Context, string, client.NetworkDisconnectOptions) (client.NetworkDisconnectResult, error)
	VolumeInspect(context.Context, string, client.VolumeInspectOptions) (client.VolumeInspectResult, error)
	VolumeCreate(context.Context, client.VolumeCreateOptions) (client.VolumeCreateResult, error)
	VolumeRemove(context.Context, string, client.VolumeRemoveOptions) (client.VolumeRemoveResult, error)
}

var _ resourceEngine = (*client.Client)(nil)

type resourceScope struct{ org, project, host, target string }

func (s resourceScope) name(short string) string {
	return runtimeidentity.ResourceName(s.org, s.project, s.host, s.target, short)
}
func (s resourceScope) labels() map[string]string {
	return map[string]string{organizationLabel: s.org, projectLabel: s.project, managedHostLabel: s.host, runtimeTargetLabel: s.target, "net.owndock.resource": "v1"}
}
func (s resourceScope) owns(labels map[string]string) bool {
	for k, v := range s.labels() {
		if v == "" || labels[k] != v {
			return false
		}
	}
	return true
}
func (s resourceScope) volume(ctx context.Context, e resourceEngine, name string) bool {
	r, err := e.VolumeInspect(ctx, name, client.VolumeInspectOptions{})
	return err == nil && r.Volume.Name == name && r.Volume.Driver == "local" && len(r.Volume.Options) == 0 && s.owns(r.Volume.Labels)
}
func (s resourceScope) network(ctx context.Context, e resourceEngine, name string) string {
	r, err := e.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	if err != nil || r.Network.Name != name || r.Network.Driver != "bridge" || !s.owns(r.Network.Labels) {
		return ""
	}
	return r.Network.ID
}
func changeResource(ctx context.Context, engine dockerDeploymentEngine, x agentprotocol.ContainerControl) bool {
	e, ok := engine.(resourceEngine)
	if !ok || !runtimeidentity.ValidResourceAction(x.Action, x.Name, x.RuntimeID != "") {
		return false
	}
	s := resourceScope{x.OrganizationID, x.ProjectID, x.ManagedHostID, x.RuntimeTargetID}
	name := s.name(x.Name)
	switch x.Action {
	case "volume_create":
		r, err := e.VolumeCreate(ctx, client.VolumeCreateOptions{Name: name, Driver: "local", Labels: s.labels()})
		return err == nil && r.Volume.Name == name && s.owns(r.Volume.Labels) && len(r.Volume.Options) == 0 && r.Volume.Driver == "local"
	case "volume_delete":
		if !s.volume(ctx, e, name) {
			return false
		}
		_, err := e.VolumeRemove(ctx, name, client.VolumeRemoveOptions{})
		return err == nil
	case "network_create":
		if s.network(ctx, e, name) != "" {
			return true
		}
		_, err := e.NetworkCreate(ctx, name, client.NetworkCreateOptions{Driver: "bridge", Labels: s.labels()})
		return err == nil
	}
	id := s.network(ctx, e, name)
	if id == "" {
		return false
	}
	var err error
	switch x.Action {
	case "network_delete":
		_, err = e.NetworkRemove(ctx, id, client.NetworkRemoveOptions{})
	case "network_connect":
		_, err = e.NetworkConnect(ctx, id, client.NetworkConnectOptions{Container: x.RuntimeID})
	case "network_disconnect":
		_, err = e.NetworkDisconnect(ctx, id, client.NetworkDisconnectOptions{Container: x.RuntimeID})
	default:
		return false
	}
	return err == nil
}

func attachResources(ctx context.Context, engine dockerDeploymentEngine, d agentprotocol.DeploymentCommand, o *client.ContainerCreateOptions) bool {
	b := d.Bindings
	if b.Empty() {
		return true
	}
	e, ok := engine.(resourceEngine)
	if !ok || !b.Valid() {
		return false
	}
	s := resourceScope{d.OrganizationID, d.ProjectID, d.ManagedHostID, d.RuntimeTargetID}
	for _, m := range b.Mounts() {
		name := s.name(m.Volume)
		if !s.volume(ctx, e, name) {
			return false
		}
		o.HostConfig.Mounts = append(o.HostConfig.Mounts, mount.Mount{Type: mount.TypeVolume, Source: name, Target: m.Path, ReadOnly: m.ReadOnly, VolumeOptions: &mount.VolumeOptions{NoCopy: true}})
	}
	for _, n := range b.NetworkNames() {
		id := s.network(ctx, e, s.name(n))
		if id == "" {
			return false
		}
		if o.NetworkingConfig == nil {
			o.NetworkingConfig = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{}}
		}
		o.NetworkingConfig.EndpointsConfig[id] = &network.EndpointSettings{NetworkID: id}
	}
	return true
}
