package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type opsSettings struct {
	Version   int  `json:"version"`
	Interval  int  `json:"interval_hours"`
	Retain    int  `json:"retain"`
	Threshold int  `json:"disk_threshold"`
	Automatic bool `json:"automatic"`
}

func (v opsSettings) valid() bool {
	return v.Version >= 1 && v.Interval >= 1 && v.Interval <= 168 && v.Retain >= 2 && v.Retain <= 90 && v.Threshold >= 50 && v.Threshold <= 99
}
func opsOwner(dir string) string {
	if os.Getenv("OWNDOCK_OPS_MODE") != "community" {
		return os.Getenv("OWNDOCK_OPS_ORG")
	}
	if !filepath.IsAbs(dir) {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, "organization"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func settingsFor(dir string) (*opsSettings, error) {
	if os.Getenv("OWNDOCK_OPS_MODE") != "community" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if os.IsNotExist(err) {
		return &opsSettings{1, 24, 7, 85, true}, nil
	}
	if err != nil {
		return nil, err
	}
	var v opsSettings
	if json.Unmarshal(b, &v) != nil || !v.valid() {
		return nil, os.ErrInvalid
	}
	return &v, nil
}
func saveSettings(dir string, v opsSettings) error {
	f, err := os.CreateTemp(dir, ".settings-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, "settings.json"))
}
