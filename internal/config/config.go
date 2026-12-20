package config

import (
	"errors"
	"os"

	"github.com/joho/godotenv"
)

const (
	defaultDatabaseURL = "postgres://postgres@localhost:5432/signflow?sslmode=disable"
	defaultSecret      = "dev-insecure-session-secret-change-me"
)

type Config struct {
	Port          string
	Env           string
	BaseURL       string
	DatabaseURL   string
	SessionSecret string // lesson 6: CSRF key is derived from this

	// Lesson 7: email.
	EmailSender  string // "console" (default) or "resend"
	ResendAPIKey string
	EmailFrom    string

	// Lesson 8: uploads. Railway's container disk is ephemeral, so in prod
	// UPLOAD_DIR must point at a mounted volume.
	UploadDir      string
	MaxUploadBytes int64
}

func (c Config) IsProd() bool { return c.Env == "prod" }

// Load reads configuration from the environment (and an optional .env file).
// Defaults let `go run` work with zero setup in dev; in prod every real value
// must come from the environment.
func Load() (Config, error) {
	_ = godotenv.Load() // .env is optional; real env vars always win

	cfg := Config{
		Port:           getenv("PORT", "8080"),
		Env:            getenv("APP_ENV", "dev"),
		BaseURL:        os.Getenv("BASE_URL"),
		DatabaseURL:    getenv("DATABASE_URL", defaultDatabaseURL),
		SessionSecret:  os.Getenv("SESSION_SECRET"),
		EmailSender:    getenv("EMAIL_SENDER", "console"),
		ResendAPIKey:   os.Getenv("RESEND_API_KEY"),
		EmailFrom:      os.Getenv("EMAIL_FROM"),
		UploadDir:      getenv("UPLOAD_DIR", "uploads"),
		MaxUploadBytes: 25 << 20, // 25 MiB
	}

	// Production guards: never silently fall back to dev defaults.
	if cfg.IsProd() {
		if os.Getenv("DATABASE_URL") == "" {
			return Config{}, errors.New("DATABASE_URL must be set when APP_ENV=prod")
		}
		if cfg.BaseURL == "" {
			return Config{}, errors.New("BASE_URL is required in production")
		}
		if cfg.SessionSecret == "" {
			return Config{}, errors.New("SESSION_SECRET is required in production")
		}
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:" + cfg.Port
	}
	if cfg.SessionSecret == "" { // dev only; prod returned above
		cfg.SessionSecret = defaultSecret
	}
	return cfg, nil
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
