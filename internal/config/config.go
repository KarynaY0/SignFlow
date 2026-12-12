package config

import (
	"errors"
	"os"

	"github.com/joho/godotenv"
)

const defaultDatabaseURL = "postgres://postgres@localhost:5432/signflow?sslmode=disable"

type Config struct {
	Port        string
	Env         string
	BaseURL     string
	DatabaseURL string
}

func (c Config) IsProd() bool { return c.Env == "prod" }

// Load reads configuration from the environment (and an optional .env file).
// Defaults let `go run` work with zero setup in dev; in prod every real value
// must come from the environment.
func Load() (Config, error) {
	_ = godotenv.Load() // .env is optional; real env vars always win

	cfg := Config{
		Port:        getenv("PORT", "8080"),
		Env:         getenv("APP_ENV", "dev"),
		BaseURL:     os.Getenv("BASE_URL"),
		DatabaseURL: getenv("DATABASE_URL", defaultDatabaseURL),
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:" + cfg.Port
	}

	// Production guard: never silently fall back to the localhost dev database.
	if cfg.IsProd() && os.Getenv("DATABASE_URL") == "" {
		return Config{}, errors.New("DATABASE_URL must be set when APP_ENV=prod")
	}
	return cfg, nil
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
