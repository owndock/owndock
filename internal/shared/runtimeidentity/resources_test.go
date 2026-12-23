package runtimeidentity

import "testing"

func TestResourceBoundaries(t *testing.T) {
	for _, b := range []Bindings{{Volume: "db", Path: "/etc"}, {Volume: "db", Path: "/data/../etc"}, {Path: "/mnt"}, {Network: "bridge/abc"}, {ReadOnly: true}, {Volume: "/var/run/docker.sock", Path: "/data"}} {
		if b.Valid() {
			t.Fatal(b)
		}
	}
	if !(Bindings{Volume: "db", Path: "/mnt/db", Network: "private"}).Valid() {
		t.Fatal("safe binding rejected")
	}
	if ResourceName("a", "p", "h", "t", "db") == ResourceName("a", "p2", "h", "t", "db") {
		t.Fatal("cross project collision")
	}
	if ValidResourceAction("network_connect", "db", false) || ValidResourceAction("volume_delete", "db", true) || ValidResourceAction("volume_create", "../db", false) {
		t.Fatal("invalid operation")
	}
}

func TestMultipleBindings(t *testing.T) {
	b := Bindings{Volumes: []VolumeMount{{"db", "/data/db", false}, {"db2", "/data/db2", true}}, Networks: []string{"front", "back"}}
	if !b.Valid() || b.Empty() || !b.Equal(b.Clone()) {
		t.Fatal(b)
	}
	for _, change := range []func(*Bindings){
		func(c *Bindings) { c.Volumes[1].Path = "/data/db/sub" },
		func(c *Bindings) { c.Volumes[1].Path = "/data" },
		func(c *Bindings) { c.Volumes[1].Volume = "db" },
		func(c *Bindings) { c.Networks[1] = "front" },
		func(c *Bindings) { c.Network = "other" },
		func(c *Bindings) { c.Volumes[1].Path = "/etc" },
		func(c *Bindings) { c.Networks = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
	} {
		c := b.Clone()
		change(&c)
		if c.Valid() || !b.Valid() {
			t.Fatal(c)
		}
	}
}
