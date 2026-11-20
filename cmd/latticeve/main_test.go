package main

import (
	"testing"
)

func TestLoopbackAddress(t *testing.T) {
	for _, tc := range []struct {
		address string
		ok      bool
	}{
		{"127.0.0.1:8080", true}, {"[::1]:8080", true},
		{":8080", false}, {"0.0.0.0:8080", false}, {"localhost:8080", false},
		{"127.0.0.1:0", false}, {"", false},
		{"127.0.0.1:http", false}, {"127.0.0.1:65536", false},
	} {
		_, err := loopbackAddress(tc.address)
		if (err == nil) != tc.ok {
			t.Fatalf("%q: %v", tc.address, err)
		}
	}
}

func TestOAuth2IntrospectionEnvironment(t *testing.T) {
	keys := []string{
		"LATTICEVE_OAUTH2_INTROSPECTION_URL", "LATTICEVE_OAUTH2_CLIENT_ID",
		"LATTICEVE_OAUTH2_CLIENT_SECRET", "LATTICEVE_OAUTH2_ISSUER", "LATTICEVE_OAUTH2_AUDIENCE",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	if authenticator, err := oauth2IntrospectorFromEnv(); err != nil || authenticator != nil {
		t.Fatalf("empty OAuth config = %v, %v; want nil, nil", authenticator, err)
	}
	t.Setenv(keys[0], "https://idp.example/introspect")
	if _, err := oauth2IntrospectorFromEnv(); err == nil {
		t.Fatal("partial OAuth config accepted")
	}
	for i, value := range []string{"http://idp.example/introspect", "client", "secret", "https://idp.example", "latticeve-api"} {
		t.Setenv(keys[i], value)
	}
	if _, err := oauth2IntrospectorFromEnv(); err == nil {
		t.Fatal("non-HTTPS provider accepted")
	}
}
