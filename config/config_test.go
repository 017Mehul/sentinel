package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDatabaseDSNPreservesCredentialDelimiters(t *testing.T) {
	cfg := DatabaseConfig{Host: "::1", Port: 5432, Name: "tenant/workspace", User: "owner name", Password: "test'' #=?@ space", SSLMode: "verify-full"}
	got, err := url.Parse(cfg.DSN())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := got.User.Password()
	if pw != cfg.Password || got.User.Username() != cfg.User || got.Hostname() != cfg.Host || got.Path != "/"+cfg.Name || got.Query().Get("sslmode") != "verify-full" {
		t.Fatal("DSN did not round-trip distinct fields")
	}
}

func TestProductionPreflight(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config-fixture")
	if err := os.WriteFile(file, []byte("synthetic fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		App:       AppConfig{Env: "production", Port: 8080, GRPCPort: 9090},
		Database:  DatabaseConfig{Host: "db.example.com", Name: "test", Password: "fixture-only-db-override", SSLMode: "verify-full"},
		Redis:     RedisConfig{Addr: "cache.example.com:6379", Password: "fixture-only-cache-override", TLSEnabled: true},
		JWT:       JWTConfig{PrivateKeyPath: file, PublicKeyPath: file, CurrentKeyID: "current", Issuer: "issuer", Audience: "app", AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour},
		SMTP:      SMTPConfig{Host: "mail.example.com", Port: 465, FromEmail: "notifier@sender.example.com", TLSEnabled: true},
		Security:  SecurityConfig{AESEncryptionKey: strings.Repeat("f", 32), BcryptCost: 12},
		TLS:       TLSConfig{Enabled: true, CertFile: file, KeyFile: file},
		CORS:      CORSConfig{AllowedOrigins: []string{"https://app.example.com"}},
		RateLimit: RateLimitConfig{Enabled: true, AuthRPM: 5, GeneralRPM: 100, Window: time.Minute},
	}
	if err := validate(&cfg); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}

	cases := []struct {
		name       string
		change     func(*Config)
		errorField string
	}{
		{"mode typo", func(c *Config) { c.App.Env = "prodution" }, "app.env"},
		{"unverified database", func(c *Config) { c.Database.SSLMode = "require" }, "database.ssl_mode"},
		{"plaintext redis", func(c *Config) { c.Redis.TLSEnabled = false }, "redis TLS"},
		{"default redis secret", func(c *Config) { c.Redis.Password = "ChangeMe" }, "redis.password"},
		{"unsigned oauth state", func(c *Config) { c.OAuth.Google.ClientID = "fixture"; c.OAuth.StateSecret = "too-short" }, "oauth.state_secret"},
		{"disabled limits", func(c *Config) { c.RateLimit.Enabled = false }, "rate limits"},
		{"malformed origin", func(c *Config) { c.CORS.AllowedOrigins = []string{"https://*.example.com"} }, "cors.allowed_origins"},
		{"origin path", func(c *Config) { c.CORS.AllowedOrigins = []string{"https://app.example.com/path"} }, "cors.allowed_origins"},
		{"certificate missing", func(c *Config) { c.TLS.CertFile = "" }, "HTTP/gRPC TLS"},
		{"cleartext email", func(c *Config) { c.SMTP.TLSEnabled = false }, "SMTP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := cfg
			tc.change(&base)
			err := validate(&base)
			if err == nil || !strings.Contains(err.Error(), tc.errorField) {
				t.Fatalf("want validation error for %s, got %v", tc.errorField, err)
			}
		})
	}
}

func TestLoadPreservesSecretCharactersInEnvironment(t *testing.T) {
	const secret = "demo: # Cx!x'20"
	t.Setenv("DB_PASSWORD", secret)
	t.Setenv("APP_ENV", "development")
	t.Setenv("APP_PORT", "8087")
	t.Setenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:5173")
	got, err := Load("../configs/app.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got.Database.Password != secret || got.App.Port != 8087 || len(got.CORS.AllowedOrigins) != 2 {
		t.Fatal("configuration did not preserve quoted settings")
	}
}
