// =============================================================================
// REMEDIATED API - SECURE VERSION
// =============================================================================
// This is the remediated version of the API with all security vulnerabilities
// fixed. Each remediation addresses specific OWASP Top 10 categories.
//
// Fixes applied:
//   A01 - Role-based access control with JWT authentication
//   A02 - bcrypt password hashing, env-based JWT secret
//   A03 - Parameterized SQL queries (no injection possible)
//   A04 - Strict input validation via DTOs
//   A05 - Security headers, proper CORS, no stack trace exposure
//   A06 - Dependency management with regular updates
//   A07 - Strong password policy, JWT expiration
//   A08 - HMAC-SHA256 JWT signature verification
//   A09 - Structured request logging and audit trails
//   A10 - SSRF endpoint removed (use allowlist if needed)
// =============================================================================

package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	log.Println("  Remediated API starting...")

	// =========================================================================
	// Load configuration from environment variables
	// =========================================================================
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf(" Failed to load configuration: %v", err)
	}
	log.Printf("   Environment: %s", cfg.GoEnv)

	// =========================================================================
	// Initialize database with parameterized queries
	// =========================================================================
	db, err := NewDatabase(cfg.DatabasePath)
	if err != nil {
		log.Fatalf(" Failed to initialize database: %v", err)
	}
	defer db.Close()
	log.Println("   Database initialized with parameterized queries")

	// =========================================================================
	// Create server with dependency injection
	// =========================================================================
	server := NewServer(db, cfg)

	// =========================================================================
	// Build middleware chain
	// =========================================================================
	rateLimiter := NewRateLimiter(100, 1*time.Minute) // 100 requests per minute per IP

	handler := server.Handler()

	// Apply middleware in reverse order (last applied = first executed)
	handler = AuthMiddleware(cfg.JWTSecret)(handler)    // JWT auth for protected routes
	handler = RateLimitMiddleware(rateLimiter)(handler) // Rate limiting
	handler = LoggingMiddleware(handler)                // Request logging
	handler = SecurityHeadersMiddleware(handler)        // Security headers
	allowedOrigins := []string{"*"}
	if cfg.IsProduction() {
		allowedOrigins = []string{} // Restrict in production
	}
	handler = CORSMiddleware(allowedOrigins)(handler) // CORS
	handler = RecoveryMiddleware(handler)             // Panic recovery

	// =========================================================================
	// Configure HTTP server with timeouts
	// =========================================================================
	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           handler,
		ReadHeaderTimeout: time.Duration(cfg.ReadTimeout) * time.Second,
		ReadTimeout:       time.Duration(cfg.ReadTimeout) * time.Second,
		WriteTimeout:      time.Duration(cfg.WriteTimeout) * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16, // 64 KB
	}

	// =========================================================================
	// Graceful shutdown
	// =========================================================================
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf(" Remediated API listening on :%d", cfg.Port)
		log.Printf("   Public endpoints:  /api/health, /api/login, /api/register")
		log.Printf("   Public endpoints:  GET /api/products, GET /api/products/{id}, GET /api/search")
		log.Printf("   Auth required:     GET /api/users/me, GET /api/users, GET /api/users/{id}")
		log.Printf("   Admin only:        POST /api/products")
		log.Printf("   Documentation:     See docs/ directory")

		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf(" Server error: %v", err)
		}
	}()

	// Wait for interrupt signal
	<-quit
	log.Println(" Shutting down server...")

	// Give outstanding requests 10 seconds to complete
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Fatalf(" Server forced to shutdown: %v", err)
	}

	log.Println(" Server stopped gracefully")
}
