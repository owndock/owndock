package runtimeidentity

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var resourceName = regexp.MustCompile("^[a-z][a-z0-9-]{0,39}$")
var mountPath = regexp.MustCompile("^/(data|mnt)(/[a-zA-Z0-9_-]+)*$")

func ValidResourceName(name string) bool { return resourceName.MatchString(name) }
func ResourceName(org, project, host, target, name string) string {
	h := sha256.Sum256([]byte(org + "\x00" + project + "\x00" + host + "\x00" + target))
	return fmt.Sprintf("od-%x-%s", h[:12], name)
}

type VolumeMount struct {
	Volume   string `json:"volume" bson:"volume"`
	Path     string `json:"path" bson:"path"`
	ReadOnly bool   `json:"read_only,omitempty" bson:"read_only,omitempty"`
}
type Bindings struct {
	Volumes  []VolumeMount `json:"volumes,omitempty" bson:"volumes,omitempty"`
	Networks []string      `json:"networks,omitempty" bson:"networks,omitempty"`
	Volume   string        `json:"volume,omitempty" bson:"volume,omitempty"`
	Path     string        `json:"path,omitempty" bson:"path,omitempty"`
	ReadOnly bool          `json:"read_only,omitempty" bson:"read_only,omitempty"`
	Network  string        `json:"network,omitempty" bson:"network,omitempty"`
}

func (b Bindings) Mounts() []VolumeMount {
	if b.Volume != "" {
		return []VolumeMount{{b.Volume, b.Path, b.ReadOnly}}
	}
	return b.Volumes
}
func (b Bindings) NetworkNames() []string {
	if b.Network != "" {
		return []string{b.Network}
	}
	return b.Networks
}
func (b Bindings) Multi() bool { return len(b.Volumes)+len(b.Networks) > 0 }
func (b Bindings) Empty() bool {
	return !b.Multi() && b.Volume == "" && b.Path == "" && !b.ReadOnly && b.Network == ""
}
func (b Bindings) Equal(c Bindings) bool {
	return slices.Equal(b.Mounts(), c.Mounts()) && slices.Equal(b.NetworkNames(), c.NetworkNames())
}
func (b Bindings) Clone() Bindings {
	b.Volumes = slices.Clone(b.Volumes)
	b.Networks = slices.Clone(b.Networks)
	return b
}
func (b Bindings) Valid() bool {
	if b.Volume == "" && (b.Path != "" || b.ReadOnly) || b.Volume != "" && len(b.Volumes) > 0 || b.Network != "" && len(b.Networks) > 0 || len(b.Volumes) > 8 || len(b.Networks) > 8 {
		return false
	}
	networks := b.NetworkNames()
	for i, n := range networks {
		if !ValidResourceName(n) || slices.Contains(networks[:i], n) {
			return false
		}
	}
	mounts := b.Mounts()
	for i, m := range mounts {
		if !ValidResourceName(m.Volume) || len(m.Path) > 128 || !mountPath.MatchString(m.Path) {
			return false
		}
		for _, prior := range mounts[:i] {
			if prior.Volume == m.Volume || strings.HasPrefix(prior.Path+"/", m.Path+"/") || strings.HasPrefix(m.Path+"/", prior.Path+"/") {
				return false
			}
		}
	}
	return true
}
func ValidResourceAction(action, name string, container bool) bool {
	if !ValidResourceName(name) {
		return false
	}
	switch action {
	case "volume_create", "volume_delete", "network_create", "network_delete":
		return !container
	case "network_connect", "network_disconnect":
		return container
	}
	return false
}
