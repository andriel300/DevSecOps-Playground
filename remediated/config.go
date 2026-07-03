// =============================================================================
// Remediated: Configuration Management
// =============================================================================
// All secrets come from environment variables, never hardcoded.
// Uses Config struct with safe defaults and validation.

package main

import (
	"fmt"
	"os"
	"strconv"
)

// Config holds all application configuration loaded from environment variables.
type Config struct {
	// Server
	Port         int
	ReadTimeout  int // seconds
	WriteTimeout int // seconds

	// Database
	DatabasePath string

	// Auth
	JWTSecret        string
	JWTExpirationMin int // minutes

	// Environment
	GoEnv string // "development" or "production"
}

// LoadConfig reads configuration from environment variables with secure defaults.
func LoadConfig() (*Config, error) {
	cfg := &Config{
		Port:             getEnvInt("PORT", 8081),
		ReadTimeout:      getEnvInt("READ_TIMEOUT", 10),
		WriteTimeout:     getEnvInt("WRITE_TIMEOUT", 10),
		DatabasePath:     getEnv("DATABASE_PATH", "./app.db"),
		JWTExpirationMin: getEnvInt("JWT_EXPIRATION_MIN", 60),
		GoEnv:            getEnv("GO_ENV", "development"),
	}

	// JWTSecret is REQUIRED - no fallback allowed
	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET environment variable is required")
	}
	if len(jwtSecret) < 32 {
		return nil, fmt.Errorf("JWT_SECRET must be at least 32 characters long")
	}
	cfg.JWTSecret = jwtSecret

	return cfg, nil
}

// IsProduction returns true if running in production mode.
func (c *Config) IsProduction() bool {
	return c.GoEnv == "production"
}

// Helper functions

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
	}
	return fallback
}
