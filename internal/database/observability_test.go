package database

import (
	"errors"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestValidateWebhookURLPolicy(t *testing.T) {
	for _, raw := range []string{
		"https://hooks.example.com/latticeve",
		"https://93.184.216.34/hooks/alert",
		"https://hooks.example.com:8443/alert?source=ve",
	} {
		if _, err := validateWebhookURL(raw); err != nil {
			t.Errorf("valid webhook URL %q rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://hooks.example.com/latticeve",
		"https://localhost/hooks",
		"https://127.0.0.1/hooks",
		"https://[::1]/hooks",
		"https://10.10.0.5/hooks",
		"https://172.16.0.5/hooks",
		"https://192.168.1.5/hooks",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.5/hooks",
		"https://user:pass@hooks.example.com/hooks",
		"ftp://hooks.example.com/hooks",
	} {
		if _, err := validateWebhookURL(raw); !errors.Is(err, catalog.ErrInvalidSpecification) {
			t.Errorf("unsafe webhook URL %q error = %v, want ErrInvalidSpecification", raw, err)
		}
	}
}
