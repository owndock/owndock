package main

import "testing"

func TestCanonicalRecoveryOrigin(t *testing.T) {
	tests := []struct {
		value string
		want  string
		ok    bool
	}{
		{"", "", true},
		{"https://ops.example.com", "https://ops.example.com", true},
		{"https://OPS.EXAMPLE.COM/", "https://ops.example.com", true},
		{"http://127.0.0.1:4173", "http://127.0.0.1:4173", true},
		{"http://localhost:4173", "http://localhost:4173", true},
		{"http://ops.example.com", "", false},
		{"https://user@ops.example.com", "", false},
		{"https://ops.example.com/path", "", false},
		{"https://ops.example.com?token=value", "", false},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := canonicalRecoveryOrigin(test.value)
			if (err == nil) != test.ok || got != test.want {
				t.Fatalf("canonicalRecoveryOrigin(%q) = %q, %v", test.value, got, err)
			}
		})
	}
}

func TestRecoveryURLKeepsTokenInFragment(t *testing.T) {
	got := recoveryURL("https://ops.example.com", "one-time_token")
	want := "https://ops.example.com/reset-password#token=one-time_token"
	if got != want {
		t.Fatalf("recoveryURL() = %q, want %q", got, want)
	}
}
