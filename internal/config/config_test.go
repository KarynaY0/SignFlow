package config

import "testing"

func clear(t *testing.T) {
	for _, k := range []string{"APP_ENV", "BASE_URL", "SESSION_SECRET", "DATABASE_URL", "PORT", "EMAIL_SENDER", "UPLOAD_DIR"} {
		t.Setenv(k, "")
	}
}

func TestLoadDevDefaults(t *testing.T) {
	clear(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://localhost:8080" || c.SessionSecret != defaultSecret || c.EmailSender != "console" ||
		c.UploadDir != "uploads" || c.MaxUploadBytes != 25<<20 || c.IsProd() {
		t.Fatalf("unexpected dev defaults: %+v", c)
	}
}

func TestLoadProdGuards(t *testing.T) {
	clear(t)
	t.Setenv("APP_ENV", "prod")
	t.Setenv("DATABASE_URL", "postgres://x")
	if _, err := Load(); err == nil || err.Error() != "BASE_URL is required in production" {
		t.Fatalf("want BASE_URL error, got %v", err)
	}
	t.Setenv("BASE_URL", "https://signflow.example")
	if _, err := Load(); err == nil || err.Error() != "SESSION_SECRET is required in production" {
		t.Fatalf("want SESSION_SECRET error, got %v", err)
	}
	t.Setenv("SESSION_SECRET", "s3cret")
	if c, err := Load(); err != nil || !c.IsProd() {
		t.Fatalf("prod with all vars should load: %v", err)
	}
}
