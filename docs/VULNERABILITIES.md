# Vulnerabilities Reference

This document details every intentional vulnerability in the `vulnerable/` API and how they are fixed in the `remediated/` version.

---

## A01: Broken Access Control

### Vulnerable
```go
// No authentication checks on most endpoints
mux.HandleFunc("/api/users", usersHandler)       // Anyone can list users
mux.HandleFunc("/api/products", productsHandler)  // Anyone can create products
```

**Impact:** Unauthenticated attackers can access sensitive data and perform privileged operations.

### Remediated
```go
// JWT middleware protects sensitive routes
mux.HandleFunc("GET /api/users", s.handleListUsers)       // Auth required
mux.HandleFunc("POST /api/products", s.handleCreateProduct) // Admin only
```

**Fix:** JWT-based authentication with role verification (admin/user).

---

## A02: Cryptographic Failures

### Vulnerable
```go
// Plain text password storage
query := fmt.Sprintf("INSERT INTO users (...) VALUES ('%s', '%s', ...)",
    username, password, ...)

// Hardcoded JWT secret
var jwtSecret = "super-secret-key"
```

**Impact:** Password theft via database breach. JWT forgery via leaked secret.

### Remediated
```go
// bcrypt hashing before storage
hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

// JWT secret from environment (required, min 32 chars)
jwtSecret := os.Getenv("JWT_SECRET")
```

**Fix:** bcrypt password hashing + HMAC-SHA256 JWT with env-based secret.

---

## A03: Injection (SQL Injection)

### Vulnerable
```go
// String concatenation = SQL Injection
query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID)
row := db.QueryRow(query)
```

**Exploit:** `GET /api/users/1 UNION SELECT * FROM users` dumps all users.

### Remediated
```go
// Parameterized query = No injection possible
query := "SELECT id, username, ... FROM users WHERE id = ?"
row := db.conn.QueryRow(query, id)
```

**Fix:** All database queries use parameterized statements with `?` placeholders.

---

## A04: Insecure Design

### Vulnerable
```go
// No input validation
body, _ := io.ReadAll(r.Body)
var data map[string]interface{}
json.Unmarshal(body, &data)
username := data["username"].(string)  // Panics if missing!
```

**Impact:** Type assertion panics, invalid data in database, application crashes.

### Remediated
```go
// DTO with strict validation
req := &CreateUserRequest{}
json.Unmarshal(body, req)
if err := req.Validate(); err != nil {
    return validation error
}
```

**Fix:** DTO pattern with field-level validation (username pattern, email format, password strength).

---

## A05: Security Misconfiguration

### Vulnerable
```go
// Stack trace exposure
http.Error(w, fmt.Sprintf("Database error: %v", err), 500)

// Debug endpoint leaks everything
func debugHandler(w http.ResponseWriter, r *http.Request) {
    json.NewEncoder(w).Encode(map[string]interface{}{
        "environment": os.Environ(),
        "jwt_secret":  jwtSecret,
        "admin_creds": hardcodedAdmin,
    })
}

// No security headers
// No timeouts on server
```

**Impact:** Information disclosure, easier exploitation, DoS via slow connections.

### Remediated
```go
// Generic error responses (no details leaked)
writeJSON(w, 500, NewInternalError())

// Security headers
w.Header().Set("X-Content-Type-Options", "nosniff")
w.Header().Set("X-Frame-Options", "DENY")
w.Header().Set("Strict-Transport-Security", "max-age=31536000")
w.Header().Set("Content-Security-Policy", "default-src 'none'")

// Server timeouts
httpServer.ReadTimeout  = 10 * time.Second
httpServer.WriteTimeout = 10 * time.Second
httpServer.IdleTimeout  = 60 * time.Second
```

**Fix:** Generic errors, security headers, server timeouts, no debug endpoint.

---

## A06: Vulnerable & Outdated Components

### Vulnerable
```go
// Using older dependency patterns with known vulnerabilities
import _ "github.com/mattn/go-sqlite3" // Older versions have CVEs
```

**Impact:** Known CVEs in dependencies can be exploited.

### Remediated
```bash
# Run regularly to check for vulnerabilities
govulncheck ./...
trivy fs .
```

**Fix:** Dependency scanning with `govulncheck` and `trivy` (documented in Makefile).

---

## A07: Identification & Authentication Failures

### Vulnerable
```go
// Weak password: "abc" is accepted
// JWT never expires
token := createJWT(username, role)  // No expiration!
```

**Impact:** Weak passwords easily bruteforced. Stolen tokens work forever.

### Remediated
```go
// Strong password policy: 8+ chars, upper+lower+digit
// JWT with configurable expiration (default 60 min)
claims.Exp = time.Now().Add(60 * time.Minute).Unix()

// JWT expiration check
if time.Now().Unix() > claims.Exp {
    return nil, "token has expired"
}
```

**Fix:** Strong password policy, JWT with expiration, auditing of failed logins.

---

## A08: Software & Data Integrity Failures

### Vulnerable
```go
// "None" algorithm JWT attack possible
// No signature algorithm verification
expectedSig := base64(header + "." + payload + "." + secret)
```

**Impact:** Attackers can forge tokens by changing the algorithm to `none`.

### Remediated
```go
// HMAC-SHA256 with proper verification
mac := hmac.New(sha256.New, []byte(secret))
mac.Write([]byte(signingInput))
signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

// Constant-time comparison
if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
    return nil, "invalid signature"
}
```

**Fix:** HMAC signature verification with constant-time comparison.

---

## A09: Security Logging & Monitoring Failures

### Vulnerable
```go
// No logging at all
// No audit trail for authentication events
// No monitoring of suspicious activity
```

**Impact:** Attacks go undetected. No forensic capability after a breach.

### Remediated
```go
// Structured request logging
log.Printf("[%s] %s %s %d %s", method, path, addr, status, duration)

// Audit logging for security events
log.Printf("[AUDIT] failed login attempt for: %s", username)
log.Printf("[AUDIT] user registered: %s", username)
log.Printf("[AUDIT] product created by %s: %s", user, product)
```

**Fix:** Request logging middleware, audit trails for auth and admin actions.

---

## A10: Server-Side Request Forgery (SSRF)

### Vulnerable
```go
// No URL validation - can access internal services
func proxyHandler(w http.ResponseWriter, r *http.Request) {
    targetURL := r.URL.Query().Get("url")
    resp, _ := http.Get(targetURL)  // Can access 169.254.169.254!
    w.Write(body)
}
```

**Exploit:** `GET /api/proxy?url=http://169.254.169.254/latest/meta-data/` accesses cloud metadata.

### Remediated
```go
// SSRF-prone endpoint completely removed
// If needed, use URL allowlist + scheme validation + network restrictions
```

**Fix:** Remove SSRF-prone endpoints. If proxying is needed, implement URL allowlist validation.
