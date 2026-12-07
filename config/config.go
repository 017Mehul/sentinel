package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the root configuration struct. All fields are validated at startup.
type Config struct {
	App       AppConfig       `mapstructure:"app"`
	Database  DatabaseConfig  `mapstructure:"database"`
	Redis     RedisConfig     `mapstructure:"redis"`
	JWT       JWTConfig       `mapstructure:"jwt"`
	Secrets   SecretsConfig   `mapstructure:"secrets"`
	NATS      NATSConfig      `mapstructure:"nats"`
	SMTP      SMTPConfig      `mapstructure:"smtp"`
	OAuth     OAuthConfig     `mapstructure:"oauth"`
	Security  SecurityConfig  `mapstructure:"security"`
	RateLimit RateLimitConfig `mapstructure:"rate_limit"`
	CORS      CORSConfig      `mapstructure:"cors"`
	HIBP      HIBPConfig      `mapstructure:"hibp"`
	OTEL      OTELConfig      `mapstructure:"otel"`
	Features  FeaturesConfig  `mapstructure:"features"`
	Webhook   WebhookConfig   `mapstructure:"webhook"`
	TLS       TLSConfig       `mapstructure:"tls"`
}

type AppConfig struct {
	Name            string        `mapstructure:"name"`
	Env             string        `mapstructure:"env"`
	Version         string        `mapstructure:"version"`
	Port            int           `mapstructure:"port"`
	GRPCPort        int           `mapstructure:"grpc_port"`
	ShutdownTimeout time.Duration `mapstructure:"shutdown_timeout"`
}

type DatabaseConfig struct {
	Host            string        `mapstructure:"host"`
	Port            int           `mapstructure:"port"`
	Name            string        `mapstructure:"name"`
	User            string        `mapstructure:"user"`
	Password        string        `mapstructure:"password"`
	SSLMode         string        `mapstructure:"ssl_mode"`
	MaxOpenConns    int           `mapstructure:"max_open_conns"`
	MaxIdleConns    int           `mapstructure:"max_idle_conns"`
	ConnMaxLifetime time.Duration `mapstructure:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `mapstructure:"conn_max_idle_time"`
}

// DSN returns a pgx-compatible connection string.
func (d DatabaseConfig) DSN() string {
	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(d.User, d.Password),
		Host:     net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
		Path:     "/" + d.Name,
		RawPath:  "/" + url.PathEscape(d.Name),
		RawQuery: url.Values{"sslmode": {d.SSLMode}}.Encode(),
	}
	return dsn.String()
}

type RedisConfig struct {
	TLSEnabled   bool          `mapstructure:"tls_enabled"`
	Addr         string        `mapstructure:"addr"`
	Password     string        `mapstructure:"password"`
	DB           int           `mapstructure:"db"`
	PoolSize     int           `mapstructure:"pool_size"`
	MinIdleConns int           `mapstructure:"min_idle_conns"`
	DialTimeout  time.Duration `mapstructure:"dial_timeout"`
	ReadTimeout  time.Duration `mapstructure:"read_timeout"`
	WriteTimeout time.Duration `mapstructure:"write_timeout"`
}

type JWTConfig struct {
	PrivateKeyPath        string        `mapstructure:"private_key_path"`
	PublicKeyPath         string        `mapstructure:"public_key_path"`
	CurrentKeyID          string        `mapstructure:"current_key_id"`
	PreviousPublicKeyPath string        `mapstructure:"previous_public_key_path"`
	PreviousKeyID         string        `mapstructure:"previous_key_id"`
	AccessTokenTTL        time.Duration `mapstructure:"access_token_ttl"`
	RefreshTokenTTL       time.Duration `mapstructure:"refresh_token_ttl"`
	Issuer                string        `mapstructure:"issuer"`
	Audience              string        `mapstructure:"audience"`
}

type SecretsConfig struct {
	Provider string      `mapstructure:"provider"`
	Vault    VaultConfig `mapstructure:"vault"`
	AWS      AWSConfig   `mapstructure:"aws"`
}

type VaultConfig struct {
	Addr      string `mapstructure:"addr"`
	Token     string `mapstructure:"token"`
	MountPath string `mapstructure:"mount_path"`
}

type AWSConfig struct {
	Region       string `mapstructure:"region"`
	SecretPrefix string `mapstructure:"secret_prefix"`
}

type NATSConfig struct {
	URL            string `mapstructure:"url"`
	StreamName     string `mapstructure:"stream_name"`
	StreamSubjects string `mapstructure:"stream_subjects"`
	ConsumerName   string `mapstructure:"consumer_name"`
}

type SMTPConfig struct {
	Host       string `mapstructure:"host"`
	Port       int    `mapstructure:"port"`
	Username   string `mapstructure:"username"`
	Password   string `mapstructure:"password"`
	FromName   string `mapstructure:"from_name"`
	FromEmail  string `mapstructure:"from_email"`
	TLSEnabled bool   `mapstructure:"tls_enabled"`
}

type OAuthConfig struct {
	StateSecret string              `mapstructure:"state_secret"`
	Google      OAuthProviderConfig `mapstructure:"google"`
	GitHub      OAuthProviderConfig `mapstructure:"github"`
}

type OAuthProviderConfig struct {
	ClientID     string `mapstructure:"client_id"`
	ClientSecret string `mapstructure:"client_secret"`
	RedirectURL  string `mapstructure:"redirect_url"`
}

type SecurityConfig struct {
	AESEncryptionKey          string        `mapstructure:"aes_encryption_key"`
	BcryptCost                int           `mapstructure:"bcrypt_cost"`
	AccountLockMaxAttempts    int           `mapstructure:"account_lock_max_attempts"`
	AccountLockDuration       time.Duration `mapstructure:"account_lock_duration"`
	PasswordResetTokenTTL     time.Duration `mapstructure:"password_reset_token_ttl"`
	EmailVerificationTokenTTL time.Duration `mapstructure:"email_verification_token_ttl"`
	IdempotencyKeyTTL         time.Duration `mapstructure:"idempotency_key_ttl"`
	ReplayDetectWindow        time.Duration `mapstructure:"replay_detect_window"`
	MFAOTPWindow              int           `mapstructure:"mfa_otp_window"`
	MFABackupCodeCount        int           `mapstructure:"mfa_backup_code_count"`
}

type RateLimitConfig struct {
	Enabled    bool          `mapstructure:"enabled"`
	AuthRPM    int           `mapstructure:"auth_rpm"`
	GeneralRPM int           `mapstructure:"general_rpm"`
	Window     time.Duration `mapstructure:"window"`
}

type CORSConfig struct {
	AllowedOrigins   []string `mapstructure:"allowed_origins"`
	AllowCredentials bool     `mapstructure:"allow_credentials"`
}

type HIBPConfig struct {
	Enabled    bool          `mapstructure:"enabled"`
	APITimeout time.Duration `mapstructure:"api_timeout"`
}

type OTELConfig struct {
	Enabled          bool    `mapstructure:"enabled"`
	ServiceName      string  `mapstructure:"service_name"`
	ExporterEndpoint string  `mapstructure:"exporter_endpoint"`
	SampleRatio      float64 `mapstructure:"sample_ratio"`
}

type FeaturesConfig struct {
	File           string        `mapstructure:"file"`
	ReloadInterval time.Duration `mapstructure:"reload_interval"`
}

type WebhookConfig struct {
	DeliveryTimeout time.Duration `mapstructure:"delivery_timeout"`
	MaxRetries      int           `mapstructure:"max_retries"`
}

type TLSConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
}

// Load reads configuration from the YAML file and overlays environment variables.
// Environment variables take precedence over file values.
func Load(configPath string) (*Config, error) {
	raw, err := os.ReadFile(configPath) // #nosec G304 -- config path is explicit startup configuration
	if err != nil {
		return nil, fmt.Errorf("reading config file %q: %w", configPath, err)
	}

	expanded := expandEnvPlaceholders(string(raw))

	v := viper.New()
	v.SetConfigType("yaml")
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	if err := v.ReadConfig(strings.NewReader(expanded)); err != nil {
		return nil, fmt.Errorf("reading config file %q: %w", configPath, err)
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshalling config: %w", err)
	}

	normalize(&cfg)

	if err := validate(&cfg); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}

	return &cfg, nil
}

var envPattern = regexp.MustCompile(`\$\{([A-Z0-9_]+)(?::([^}]*))?\}`)
var wholeYAMLScalar = regexp.MustCompile(`(?m)^([ \t]*[A-Za-z0-9_-]+:[ \t]*)(\$\{[A-Z0-9_]+(?::[^}\r\n]*)?\})([ \t]*(?:#[^\r\n]*)?)$`)

// expandEnvPlaceholders resolves ${VAR:default} placeholders before YAML parsing.
func expandEnvPlaceholders(input string) string {
	resolve := func(match string) string {
		parts := envPattern.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		if value, ok := os.LookupEnv(parts[1]); ok {
			return value
		}
		return parts[2]
	}

	// Quoting full scalar placeholders preserves passwords and other values
	// containing characters YAML otherwise interprets as syntax or comments.
	lines := strings.Split(input, "\n")
	for i, line := range lines {
		if scalar := wholeYAMLScalar.FindStringSubmatch(line); len(scalar) == 4 {
			literal, _ := json.Marshal(resolve(scalar[2]))
			lines[i] = scalar[1] + string(literal) + scalar[3]
			continue
		}
		lines[i] = envPattern.ReplaceAllStringFunc(line, resolve)
	}
	return strings.Join(lines, "\n")
}

// normalize adjusts values that are commonly expressed as delimited strings in env vars.
func normalize(cfg *Config) {
	if len(cfg.CORS.AllowedOrigins) == 1 && strings.Contains(cfg.CORS.AllowedOrigins[0], ",") {
		parts := strings.Split(cfg.CORS.AllowedOrigins[0], ",")
		cfg.CORS.AllowedOrigins = cfg.CORS.AllowedOrigins[:0]
		for _, part := range parts {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.CORS.AllowedOrigins = append(cfg.CORS.AllowedOrigins, trimmed)
			}
		}
	}
}

// validate enforces mandatory configuration rules at startup so the service
// fails fast rather than discovering misconfiguration at runtime.
func validate(cfg *Config) error {
	var errs []string

	if cfg.App.Env != "development" && cfg.App.Env != "test" && cfg.App.Env != "production" {
		errs = append(errs, "app.env must be development, test, or production")
	}
	if cfg.App.Port <= 0 || cfg.App.Port > 65535 {
		errs = append(errs, "app.port must be between 1 and 65535")
	}
	if cfg.App.GRPCPort <= 0 || cfg.App.GRPCPort > 65535 || cfg.App.GRPCPort == cfg.App.Port {
		errs = append(errs, "app.grpc_port must be between 1 and 65535 and differ from app.port")
	}
	if cfg.Database.Host == "" {
		errs = append(errs, "database.host must be set")
	}
	if cfg.Database.Name == "" {
		errs = append(errs, "database.name must be set")
	}
	if cfg.Redis.Addr == "" {
		errs = append(errs, "redis.addr must be set")
	}
	if cfg.JWT.PrivateKeyPath == "" {
		errs = append(errs, "jwt.private_key_path must be set")
	}
	if cfg.JWT.PublicKeyPath == "" {
		errs = append(errs, "jwt.public_key_path must be set")
	}
	if cfg.JWT.Issuer == "" {
		errs = append(errs, "jwt.issuer must be set")
	}
	if len(cfg.Security.AESEncryptionKey) != 32 {
		errs = append(errs, "security.aes_encryption_key must be exactly 32 bytes")
	}
	if cfg.Security.BcryptCost < 10 || cfg.Security.BcryptCost > 14 {
		errs = append(errs, "security.bcrypt_cost must be between 10 and 14")
	}

	if cfg.IsProduction() {
		if placeholder(cfg.Database.Password) {
			errs = append(errs, "database.password must be set to a non-default value in production")
		}
		if oauthConfigured(cfg.OAuth) && (len(cfg.OAuth.StateSecret) < 32 || placeholder(cfg.OAuth.StateSecret)) {
			errs = append(errs, "oauth.state_secret must be non-default and at least 32 bytes when OAuth is enabled in production")
		}
		if placeholder(cfg.Security.AESEncryptionKey) {
			errs = append(errs, "security.aes_encryption_key must be a non-default value in production")
		}
		if cfg.Database.SSLMode != "verify-full" {
			errs = append(errs, "database.ssl_mode must be verify-full in production")
		}
		if !cfg.Redis.TLSEnabled || placeholder(cfg.Redis.Password) {
			errs = append(errs, "redis TLS and a non-default redis.password are required in production")
		}
		if !cfg.RateLimit.Enabled || cfg.RateLimit.AuthRPM <= 0 || cfg.RateLimit.GeneralRPM <= 0 || cfg.RateLimit.Window <= 0 {
			errs = append(errs, "valid enabled rate limits are required in production")
		}
		if cfg.JWT.Audience == "" || cfg.JWT.CurrentKeyID == "" || cfg.JWT.AccessTokenTTL <= 0 || cfg.JWT.AccessTokenTTL > time.Hour || cfg.JWT.RefreshTokenTTL <= cfg.JWT.AccessTokenTTL {
			errs = append(errs, "JWT audience, key ID and valid token lifetimes are required in production")
		}
		from, fromErr := mail.ParseAddress(cfg.SMTP.FromEmail)
		if fromErr != nil || from.Address == "noreply@example.com" {
			errs = append(errs, "smtp.from_email must be a configured sender in production")
		}
		if !cfg.SMTP.TLSEnabled || strings.TrimSpace(cfg.SMTP.Host) == "" || cfg.SMTP.Host == "localhost" || cfg.SMTP.Port <= 0 || cfg.SMTP.Port > 65535 {
			errs = append(errs, "a TLS-enabled remote SMTP server is required in production")
		}
		if cfg.JWT.PrivateKeyPath == "" || cfg.JWT.PublicKeyPath == "" {
			errs = append(errs, "jwt key paths must be set in production")
		} else {
			if _, err := os.Stat(cfg.JWT.PrivateKeyPath); err != nil {
				errs = append(errs, "jwt.private_key_path must point to an existing key in production")
			}
			if _, err := os.Stat(cfg.JWT.PublicKeyPath); err != nil {
				errs = append(errs, "jwt.public_key_path must point to an existing key in production")
			}
		}
		if (cfg.JWT.PreviousPublicKeyPath == "") != (cfg.JWT.PreviousKeyID == "") || (cfg.JWT.PreviousKeyID != "" && cfg.JWT.PreviousKeyID == cfg.JWT.CurrentKeyID) {
			errs = append(errs, "jwt previous key path and distinct previous key ID must be configured together")
		}
		if !cfg.TLS.Enabled || !regularFile(cfg.TLS.CertFile) || !regularFile(cfg.TLS.KeyFile) {
			errs = append(errs, "HTTP/gRPC TLS with certificate and key files is required in production")
		}
		if len(cfg.CORS.AllowedOrigins) == 0 {
			errs = append(errs, "cors.allowed_origins must contain at least one origin in production")
		}
		for _, origin := range cfg.CORS.AllowedOrigins {
			parsed, err := url.Parse(origin)
			if origin == "*" || err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(parsed.Host, "*%") {
				errs = append(errs, "cors.allowed_origins must contain explicit HTTPS origins (wildcards are forbidden) in production")
				break
			}
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

func oauthConfigured(cfg OAuthConfig) bool {
	return cfg.Google.ClientID != "" || cfg.Google.ClientSecret != "" || cfg.GitHub.ClientID != "" || cfg.GitHub.ClientSecret != ""
}

func placeholder(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "" || strings.Contains(value, "changeme") || value == "change-me" || value == "password" || value == "secret" || value == "postgres" || value == "redis"
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// IsDevelopment returns true when running in local development mode.
func (c *Config) IsDevelopment() bool {
	return c.App.Env == "development"
}

// IsProduction returns true when running in production mode.
func (c *Config) IsProduction() bool {
	return c.App.Env == "production"
}
