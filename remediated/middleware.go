// =============================================================================
// Remediated: Middleware Layer
// =============================================================================
// Provides security middleware: authentication, CORS, request logging,
// rate limiting, security headers, and panic recovery.

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// =============================================================================
// JWT implementation (proper)
// =============================================================================

// Claims represents JWT claims.
type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Exp      int64  `json:"exp"`
	Iat      int64  `json:"iat"`
}

// createJWT creates a signed JWT token.
func createJWT(username, role string, secret string, expirationMinutes int) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

	claims := Claims{
		Username: username,
		Role:     role,
		Exp:      time.Now().Add(time.Duration(expirationMinutes) * time.Minute).Unix(),
		Iat:      time.Now().Unix(),
	}
	claimsJSON, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(claimsJSON)

	// Create signature using HMAC-SHA256
	signingInput := fmt.Sprintf("%s.%s", header, payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return fmt.Sprintf("%s.%s.%s", header, payload, signature)
}

// verifyJWT verifies a JWT token and extracts claims.
func verifyJWT(tokenString string, secret string) (*Claims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid token format")
	}

	// Verify signature
	signingInput := fmt.Sprintf("%s.%s", parts[0], parts[1])
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return nil, fmt.Errorf("invalid token signature")
	}

	// Decode payload
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid token payload: %w", err)
	}

	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("invalid token claims: %w", err)
	}

	// Check expiration
	if time.Now().Unix() > claims.Exp {
		return nil, fmt.Errorf("token has expired")
	}

	return &claims, nil
}

// =============================================================================
// Auth Middleware
// =============================================================================

// PublicRoutes defines paths that don't require authentication.
// The AuthMiddleware will pass these through without validation.
var PublicRoutes = []string{
	"/api/health",
	"/api/login",
	"/api/register",
	"/api/products",
	"/api/search",
}

// isPublicPath checks if a path is in the public routes list.
func isPublicPath(path string) bool {
	for _, p := range PublicRoutes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// AuthMiddleware validates JWT tokens for protected routes.
// Public routes are passed through without authentication.
func AuthMiddleware(jwtSecret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip auth for public routes
			if isPublicPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("missing Authorization header"))
				return
			}

			// Expected format: "Bearer <token>"
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("invalid Authorization header format"))
				return
			}

			claims, err := verifyJWT(parts[1], jwtSecret)
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError(fmt.Sprintf("invalid token: %v", err)))
				return
			}

			// Store claims in request context
			ctx := contextWithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// =============================================================================
// CORS Middleware (restrictive)
// =============================================================================

// CORSMiddleware applies secure CORS policies. In production, restrict origins.
func CORSMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// In development, allow all origins. In production, validate.
			if len(allowedOrigins) == 0 || allowedOrigins[0] == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				for _, allowed := range allowedOrigins {
					if origin == allowed {
						w.Header().Set("Access-Control-Allow-Origin", origin)
						break
					}
				}
			}

			// Explicit, restricted methods and headers
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Max-Age", "86400") // 24 hours

			if r.Method == "OPTIONS" {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// =============================================================================
// Security Headers Middleware
// =============================================================================

// SecurityHeadersMiddleware adds security-related HTTP headers.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none';")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate")

		next.ServeHTTP(w, r)
	})
}

// =============================================================================
// Request Logging Middleware
// =============================================================================

// loggingResponseWriter wraps http.ResponseWriter to capture the status code.
type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (lrw *loggingResponseWriter) WriteHeader(code int) {
	lrw.statusCode = code
	lrw.ResponseWriter.WriteHeader(code)
}

// LoggingMiddleware logs all HTTP requests with status codes and duration.
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Sanitize path for logging (don't log query strings with sensitive data)
		path := r.URL.Path
		if len(path) > 200 {
			path = path[:200] + "..."
		}

		lrw := &loggingResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(lrw, r)

		duration := time.Since(start)

		// Structured log format
		log.Printf("[%s] %s %s %d %s",
			r.Method,
			path,
			r.RemoteAddr,
			lrw.statusCode,
			duration,
		)
	})
}

// =============================================================================
// Rate Limiting Middleware
// =============================================================================

// RateLimiter is a simple in-memory rate limiter (token bucket per IP).
type RateLimiter struct {
	mu       sync.Mutex
	visitors map[string]*rateLimiterEntry
	limit    int
	window   time.Duration
}

type rateLimiterEntry struct {
	count   int
	resetAt time.Time
}

// NewRateLimiter creates a new rate limiter.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		visitors: make(map[string]*rateLimiterEntry),
		limit:    limit,
		window:   window,
	}
	// Periodically clean up stale entries
	go func() {
		ticker := time.NewTicker(window)
		for range ticker.C {
			rl.mu.Lock()
			now := time.Now()
			for ip, entry := range rl.visitors {
				if now.After(entry.resetAt) {
					delete(rl.visitors, ip)
				}
			}
			rl.mu.Unlock()
		}
	}()
	return rl
}

func (rl *RateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	entry, exists := rl.visitors[ip]
	if !exists || time.Now().After(entry.resetAt) {
		rl.visitors[ip] = &rateLimiterEntry{
			count:   1,
			resetAt: time.Now().Add(rl.window),
		}
		return true
	}

	entry.count++
	return entry.count <= rl.limit
}

// RateLimitMiddleware limits requests per IP address.
func RateLimitMiddleware(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract IP, respecting X-Forwarded-For
			ip := r.RemoteAddr
			if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
				ip = strings.Split(fwd, ",")[0]
			}

			if !rl.allow(ip) {
				w.Header().Set("Retry-After", fmt.Sprintf("%.0f", rl.window.Seconds()))
				writeJSON(w, http.StatusTooManyRequests, APIError{
					Code:    429,
					Message: "Too many requests. Please try again later.",
				})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// =============================================================================
// Panic Recovery Middleware
// =============================================================================

// RecoveryMiddleware catches panics and returns a 500 error without
// exposing stack traces to the client.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[PANIC] recovered from panic: %v", rec)
				writeJSON(w, http.StatusInternalServerError, NewInternalError())
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// =============================================================================
// Context helpers
// =============================================================================

type contextKey string

const claimsContextKey = contextKey("jwt_claims")

func contextWithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey, claims)
}

func getClaimsFromContext(ctx context.Context) *Claims {
	claims, _ := ctx.Value(claimsContextKey).(*Claims)
	return claims
}
