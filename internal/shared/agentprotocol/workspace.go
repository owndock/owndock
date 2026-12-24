package agentprotocol

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"
)

type CPUScale struct {
	Min int64 `json:"min_milli"`
	Max int64 `json:"max_milli"`
}

func (v CPUScale) Valid() bool { return v.Min >= 10 && v.Min < v.Max && v.Max <= 64000 }

type Replicas struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

func (r Replicas) Valid() bool { return r.Min >= 1 && r.Min <= r.Max && r.Max <= 8 }

const MaxTransfer = 256 << 20

type Transfer struct {
	Resume bool   `json:"resume,omitempty"`
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
}

var transferID = regexp.MustCompile("^[0-9a-f]{32}$")

type ContainerTask struct {
	Replicas *Replicas `json:"replicas,omitempty"`
	Transfer *Transfer `json:"transfer,omitempty"`
	Scale    *CPUScale `json:"scale,omitempty"`
	Dir      string    `json:"dir,omitempty"`
	Data     string    `json:"data,omitempty"`
	Mount    string    `json:"mount,omitempty"`
	File     string    `json:"file,omitempty"`
	Text     string    `json:"text,omitempty"`
	CPU      int64     `json:"cpu_milli,omitempty"`
	Memory   int64     `json:"memory_mib,omitempty"`
}
type ContainerView struct {
	Replicas    *Replicas `json:"replicas,omitempty"`
	Ready       int       `json:"ready,omitempty"`
	Size        int64     `json:"size,omitempty"`
	Scale       *CPUScale `json:"scale,omitempty"`
	Directories []string  `json:"directories,omitempty"`
	Data        string    `json:"data,omitempty"`
	Truncated   bool      `json:"truncated,omitempty"`
	Files       []string  `json:"files,omitempty"`
	Mounts      []string  `json:"mounts,omitempty"`
	Text        string    `json:"text,omitempty"`
	CPU         int64     `json:"cpu_milli"`
	Memory      int64     `json:"memory_mib"`
}

var mountPattern = regexp.MustCompile("^/(data|mnt)(/[A-Za-z0-9_-]+)*$")
var filePattern = regexp.MustCompile("^[A-Za-z0-9_][a-zA-Z0-9_.-]{0,99}$")

func ValidFile(name string) bool { return filePattern.MatchString(name) }
func ValidText(text string) bool {
	return len(text) <= 8192 && utf8.ValidString(text) && !strings.ContainsRune(text, 0)
}
func ValidData(s string) bool {
	if len(s) > 43692 || strings.ContainsAny(s, "\r\n") {
		return false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(data) <= 32768
}
func (t ContainerTask) Valid(action string) bool {
	if action == "processes" || action == "diagnostic_files" {
		return t == (ContainerTask{})
	}
	if action == "preview" {
		return t == (ContainerTask{File: t.File}) && len(t.File) <= 192 && strings.HasPrefix(t.File, "/") && !strings.Contains(t.File, "..")
	}
	if action == "replicas" {
		return (t.Replicas == nil || t.Replicas.Valid()) && t == (ContainerTask{Replicas: t.Replicas})
	}
	if t.Replicas != nil {
		return false
	}
	if t.Transfer != nil {
		v := t.Transfer
		if !transferID.MatchString(v.ID) || v.Offset < 0 || v.Size < 0 || v.Size > MaxTransfer || v.Offset > v.Size || t.Text != "" || !ValidFile(t.File) {
			return false
		}
		switch action {
		case "put_part":
			raw, err := base64.StdEncoding.Strict().DecodeString(t.Data)
			if err != nil || !ValidData(t.Data) || int64(len(raw)) != min(32768, v.Size-v.Offset) {
				return false
			}
		case "get_part", "cancel_part":
			if t.Data != "" {
				return false
			}
		default:
			return false
		}
		t.Transfer = nil
		t.Data = ""
		return t.Valid("download")
	}
	if action == "autoscale" {
		return (t.Scale == nil || t.Scale.Valid()) && t == (ContainerTask{Scale: t.Scale})
	}
	if t.Scale != nil {
		return false
	}
	if action == "limits" {
		return t.CPU >= 10 && t.CPU <= 64000 && t.Memory >= 16 && t.Memory <= 1048576 && t == (ContainerTask{CPU: t.CPU, Memory: t.Memory})
	}
	if action == "inspect" {
		return t == (ContainerTask{})
	}
	if t.CPU != 0 || t.Memory != 0 || len(t.Mount) > 128 || !mountPattern.MatchString(t.Mount) || len(t.Dir) > 512 {
		return false
	}
	if t.Dir != "" {
		parts := strings.Split(t.Dir, "/")
		if len(parts) > 8 {
			return false
		}
		for _, part := range parts {
			if !ValidFile(part) {
				return false
			}
		}
	}
	if action == "files" {
		return t.File == "" && t.Text == "" && t.Data == ""
	}
	if !ValidFile(t.File) {
		return false
	}
	switch action {
	case "upload":
		return t.Text == "" && ValidData(t.Data)
	case "write":
		return t.Data == "" && ValidText(t.Text)
	case "mkdir":
		return strings.Count(t.Dir, "/") < 7 && len(t.Dir)+1+len(t.File) <= 512 && t.Data == "" && t.Text == ""
	case "read", "download":
		return t.Data == "" && t.Text == ""
	}
	return false
}
