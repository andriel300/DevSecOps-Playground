// =============================================================================
//  VULNERABLE API - DO NOT USE IN PRODUCTION
// =============================================================================
// This API contains INTENTIONAL security vulnerabilities for educational
// and portfolio demonstration purposes. Each vulnerability maps to the
// OWASP Top 10 (2021) classification.
//
// Vulnerabilities included:
//   A01 - Broken Access Control
//   A02 - Cryptographic Failures
//   A03 - Injection (SQL Injection)
//   A04 - Insecure Design
//   A05 - Security Misconfiguration
//   A06 - Vulnerable & Outdated Components
//   A07 - Identification & Authentication Failures
//   A08 - Software & Data Integrity Failures (incomplete verification)
//   A09 - Security Logging & Monitoring Failures
//   A10 - Server-Side Request Forgery (SSRF)
// =============================================================================

package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	// A06: Using an older API pattern with SQLite
	_ "github.com/mattn/go-sqlite3"

	"golang.org/x/crypto/bcrypt" // imported but NOT used for password hashing!
	// A02: Passwords are stored in plain text - no bcrypt used
)

// =============================================================================
// Global state - no dependency injection, no config management
// =============================================================================

var db *sql.DB

// A02: Hardcoded JWT secret - this is a cryptographic failure
// A05: Secret hardcoded in source code
var jwtSecret = "super-secret-key"

// A07: Hardcoded admin credentials
var hardcodedAdmin = map[string]string{
	"username": "admin",
	"password": "admin123", // Weak credentials
}

// =============================================================================
// Models - no proper types, using maps everywhere (insecure design)
// =============================================================================

type User struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	// A02: Password exposed in JSON responses
	Password string  `json:"password"` //  Plain text password exposed!
	Email    string  `json:"email"`
	Role     string  `json:"role"`
	Balance  float64 `json:"balance"`
}

type Product struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Price       float64 `json:"price"`
	Category    string  `json:"category"`
}

// =============================================================================
// A09: NO LOGGING CAPABILITY - no audit trail, no monitoring
// =============================================================================

func main() {
	var err error
	const sqlDriver = "sqlite3"

	// A06: Using a deliberately outdated connection pattern
	db, err = sql.Open(sqlDriver, "./app.db?_journal_mode=WAL")
	if err != nil {
		// A05: Stack trace exposure - printing raw error
		panic(fmt.Sprintf("Failed to connect to database: %v", err))
	}
	defer db.Close()

	// Allow multiple simultaneous connections - no connection pooling limits
	db.SetMaxOpenConns(100)
	db.SetMaxIdleConns(50)

	initDatabase()

	// =========================================================================
	// A05: CORS misconfiguration - allows all origins
	// A09: No request logging middleware
	// =========================================================================
	mux := http.NewServeMux()

	// =========================================================================
	// Routes
	// =========================================================================
	mux.HandleFunc("/api/users", usersHandler)           // A01, A03
	mux.HandleFunc("/api/users/", userByIDHandler)       // A01, A03
	mux.HandleFunc("/api/login", loginHandler)           // A02, A07
	mux.HandleFunc("/api/products", productsHandler)     // A01, A03
	mux.HandleFunc("/api/products/", productByIDHandler) // A01, A03
	mux.HandleFunc("/api/search", searchHandler)         // A03
	mux.HandleFunc("/api/register", registerHandler)     // A02, A04
	mux.HandleFunc("/api/debug", debugHandler)           // A05
	mux.HandleFunc("/api/proxy", proxyHandler)           // A10
	mux.HandleFunc("/api/health", healthHandler)

	// =========================================================================
	// A05: No TLS, no security headers, no timeout configuration
	// =========================================================================
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf(" VULNERABLE API starting on :%s", port)
	log.Printf(" WARNING: This API has intentional security vulnerabilities!")
	log.Printf(" Do not expose to the internet!")

	// A05: No ReadTimeout, WriteTimeout, IdleTimeout, or MaxHeaderBytes
	// A09: No error logging on server shutdown
	err = http.ListenAndServe(":"+port, corsMiddleware(mux))
	if err != nil {
		panic(err) // A05: Stack trace exposure on server error
	}
}

// =============================================================================
// A05: Permissive CORS - no restrictions
// =============================================================================
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A05: Wildcard CORS - allows any origin
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "*")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		// A05: No Content-Security-Policy, no X-Content-Type-Options, etc.

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// =============================================================================
// Database initialization
// =============================================================================
func initDatabase() {
	// A03: SQL Injection in table creation - concatenating user input
	createUsers := `CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		password TEXT NOT NULL,
		email TEXT NOT NULL,
		role TEXT DEFAULT 'user',
		balance REAL DEFAULT 0.0
	)`

	_, err := db.Exec(createUsers)
	if err != nil {
		panic(fmt.Sprintf("Failed to create users table: %v", err))
	}

	createProducts := `CREATE TABLE IF NOT EXISTS products (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT,
		price REAL NOT NULL,
		category TEXT DEFAULT 'general'
	)`

	_, err = db.Exec(createProducts)
	if err != nil {
		panic(fmt.Sprintf("Failed to create products table: %v", err))
	}

	// Seed data with plain text passwords (A02)
	seedUsers := []struct {
		username, password, email, role string
		balance                         float64
	}{
		{"admin", "admin123", "admin@example.com", "admin", 10000.0},
		{"user1", "password123", "user1@example.com", "user", 500.0},
		{"user2", "qwerty123", "user2@example.com", "user", 250.0},
		{"dev", "letmein", "dev@example.com", "developer", 100.0},
	}

	for _, u := range seedUsers {
		// A03: SQL Injection via string concatenation
		query := fmt.Sprintf("INSERT OR IGNORE INTO users (username, password, email, role, balance) VALUES ('%s', '%s', '%s', '%s', %f)",
			u.username, u.password, u.email, u.role, u.balance)
		db.Exec(query)
	}

	seedProducts := []struct {
		name, description, category string
		price                       float64
	}{
		{"Laptop Pro", "High-performance laptop", "electronics", 2499.99},
		{"Wireless Mouse", "Ergonomic wireless mouse", "electronics", 49.99},
		{"Coffee Maker", "Programmable 12-cup coffee maker", "home", 89.99},
		{"Running Shoes", "Lightweight running shoes", "sports", 129.99},
		{"Yoga Mat", "Premium non-slip yoga mat", "sports", 39.99},
		{"Desk Lamp", "LED desk lamp with adjustable brightness", "home", 59.99},
	}

	for _, p := range seedProducts {
		// A03: SQL Injection via string concatenation
		query := fmt.Sprintf("INSERT OR IGNORE INTO products (name, description, price, category) VALUES ('%s', '%s', %f, '%s')",
			p.name, p.description, p.price, p.category)
		db.Exec(query)
	}
}

// =============================================================================
// A01: Broken Access Control - no authentication checks on most endpoints
// =============================================================================

// usersHandler handles listing and creating users
// A01: No authentication required to list users
func usersHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		listUsers(w, r)
	case "POST":
		createUser(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// A01: Any unauthenticated user can list all users (including passwords!)
// A02: Passwords are returned in the response
func listUsers(w http.ResponseWriter, r *http.Request) {
	// A03: SQL Injection - raw query
	query := "SELECT id, username, password, email, role, balance FROM users"

	rows, err := db.Query(query)
	if err != nil {
		// A05: Stack trace exposure
		http.Error(w, fmt.Sprintf("Database error: %v", err), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		err := rows.Scan(&u.ID, &u.Username, &u.Password, &u.Email, &u.Role, &u.Balance)
		if err != nil {
			// A05: Stack trace exposure
			http.Error(w, fmt.Sprintf("Scan error: %v", err), http.StatusInternalServerError)
			return
		}
		users = append(users, u)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(users) // A02: passwords in response
}

func createUser(w http.ResponseWriter, r *http.Request) {
	// A04: No input validation - no DTO, no content type check
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	// A04: Unstructured data parsing - no validation
	var data map[string]interface{}
	json.Unmarshal(body, &data)

	username := data["username"].(string)
	// A02: Password stored in plain text
	password := data["password"].(string) //  No hashing!
	email := data["email"].(string)

	// A03: SQL Injection via string concatenation
	query := fmt.Sprintf("INSERT INTO users (username, password, email, role, balance) VALUES ('%s', '%s', '%s', 'user', 0.0)",
		escapeSQL(username), escapeSQL(password), escapeSQL(email))

	_, err := db.Exec(query)
	if err != nil {
		// A05: Full error disclosure
		http.Error(w, fmt.Sprintf("Failed to create user: %v", err), http.StatusInternalServerError)
		return
	}

	// A02: Returning the plain text password in response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":  "User created successfully",
		"username": username,
		"password": password, //  Returning password!
		"email":    email,
	})
}

// =============================================================================
// A03: SQL Injection - the classic vulnerability
// =============================================================================

// userByIDHandler demonstrates SQL Injection via URL parameter
// Example: GET /api/users/1 UNION SELECT * FROM users--
func userByIDHandler(w http.ResponseWriter, r *http.Request) {
	// Extract ID from URL path /api/users/{id}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}
	userID := parts[3] // Directly from URL, no sanitization!

	// A03: SQL Injection - string concatenation with user input
	query := fmt.Sprintf("SELECT id, username, password, email, role, balance FROM users WHERE id = %s", userID)

	row := db.QueryRow(query)

	var u User
	err := row.Scan(&u.ID, &u.Username, &u.Password, &u.Email, &u.Role, &u.Balance)
	if err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "User not found", http.StatusNotFound)
			return
		}
		// A05: Stack trace exposure
		http.Error(w, fmt.Sprintf("Query error: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(u)
}

// productByIDHandler - same SQL Injection vulnerability
func productByIDHandler(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}
	productID := parts[3]

	// A03: SQL Injection
	query := fmt.Sprintf("SELECT id, name, description, price, category FROM products WHERE id = %s", productID)

	row := db.QueryRow(query)

	var p Product
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category)
	if err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "Product not found", http.StatusNotFound)
			return
		}
		http.Error(w, fmt.Sprintf("Query error: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}

// productsHandler - demonstrates SQL Injection in query parameters
func productsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		// A01: No authentication
		// A03: SQL Injection via query string parameter
		category := r.URL.Query().Get("category")

		var query string
		var rows *sql.Rows
		var err error

		if category != "" {
			// A03: SQL Injection via category parameter
			// Example: /api/products?category=electronics' UNION SELECT * FROM users--
			query = fmt.Sprintf("SELECT id, name, description, price, category FROM products WHERE category = '%s'", category)
			rows, err = db.Query(query)
		} else {
			query = "SELECT id, name, description, price, category FROM products"
			rows, err = db.Query(query)
		}

		if err != nil {
			http.Error(w, fmt.Sprintf("Query error: %v", err), http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var products []Product
		for rows.Next() {
			var p Product
			rows.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category)
			products = append(products, p)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(products)
		return
	}

	// A01: No authentication for creating products
	if r.Method == "POST" {
		createProduct(w, r)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// A04: No input validation on product creation
func createProduct(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	var p Product
	json.Unmarshal(body, &p) // A04: No validation!

	// A03: SQL Injection in INSERT
	query := fmt.Sprintf("INSERT INTO products (name, description, price, category) VALUES ('%s', '%s', %f, '%s')",
		p.Name, p.Description, p.Price, p.Category)

	_, err := db.Exec(query)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to create product: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"message": "Product created"})
}

// =============================================================================
// A03: SQL Injection in search endpoint
// =============================================================================
// Example: /api/search?q=' UNION SELECT username, password, email, role, id FROM users--
func searchHandler(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")

	// A03: SQL Injection via search query
	sqlQuery := fmt.Sprintf("SELECT id, name, description, price, category FROM products WHERE name LIKE '%%%s%%' OR description LIKE '%%%s%%'",
		query, query)

	rows, err := db.Query(sqlQuery)
	if err != nil {
		http.Error(w, fmt.Sprintf("Search error: %v", err), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category)
		products = append(products, p)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(products)
}

// =============================================================================
// A02: Cryptographic Failures - JWT with hardcoded secret
// A07: Weak authentication
// =============================================================================
func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	json.Unmarshal(body, &creds)

	// A03: SQL Injection in login
	query := fmt.Sprintf("SELECT id, username, password, email, role, balance FROM users WHERE username = '%s' AND password = '%s'",
		creds.Username, creds.Password)

	row := db.QueryRow(query)
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.Password, &u.Email, &u.Role, &u.Balance)
	if err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "Invalid credentials", http.StatusUnauthorized)
			return
		}
		http.Error(w, fmt.Sprintf("Login error: %v", err), http.StatusInternalServerError)
		return
	}

	// A02: JWT with hardcoded secret - no proper signing
	// A07: Token never expires
	token := createJWT(u.Username, u.Role)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"token":    token,
		"username": u.Username,
		"role":     u.Role,
	})
}

// A02: Hardcoded JWT secret
// A07: JWT without expiration
func createJWT(username, role string) string {
	// Simple base64-encoded token - NOT a real JWT, just looks like one
	// This is intentionally insecure
	header := base64Encode(`{"alg":"HS256","typ":"JWT"}`)
	payload := base64Encode(fmt.Sprintf(`{"username":"%s","role":"%s","iat":%d}`,
		username, role, time.Now().Unix()))
	// A02: Hardcoded secret
	signature := base64Encode(fmt.Sprintf("%s.%s.%s", header, payload, jwtSecret))

	return fmt.Sprintf("%s.%s.%s", header, payload, signature)
}

// verifyJWT - Broken JWT verification
func verifyJWT(tokenString string) (string, string, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return "", "", fmt.Errorf("invalid token format")
	}

	// A02: Using hardcoded secret for verification
	expectedSig := base64Encode(fmt.Sprintf("%s.%s.%s", parts[0], parts[1], jwtSecret))
	if parts[2] != expectedSig {
		// A08: Incomplete signature verification - doesn't check algorithm
		// The "none" algorithm attack is possible here
		return "", "", fmt.Errorf("invalid signature")
	}

	payload, _ := base64Decode(parts[1])
	var claims struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	json.Unmarshal([]byte(payload), &claims)

	return claims.Username, claims.Role, nil
}

// =============================================================================
// A02: Passwords stored in plain text during registration
// A04: No input validation
// =============================================================================
func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	// A04: No validation of input fields
	var data map[string]interface{}
	json.Unmarshal(body, &data)

	username := data["username"].(string)
	password := data["password"].(string) // A02: Plain text!
	email := data["email"].(string)

	// A07: No password policy - "abc" is a valid password
	// No minimum length, no complexity requirements

	// A03: SQL Injection in registration
	query := fmt.Sprintf("INSERT INTO users (username, password, email, role, balance) VALUES ('%s', '%s', '%s', 'user', 0.0)",
		username, password, email)

	_, err := db.Exec(query)
	if err != nil {
		http.Error(w, fmt.Sprintf("Registration failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"message":  "Registration successful",
		"username": username,
	})
}

// =============================================================================
// A05: Security Misconfiguration - Debug endpoint exposing internal state
// =============================================================================
func debugHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// A05: Exposing sensitive system information
	info := map[string]interface{}{
		"go_version":    os.Getenv("GOVERSION"),
		"hostname":      getHostname(),
		"environment":   os.Environ(), // A05: ALL environment variables exposed!
		"jwt_secret":    jwtSecret,    //  Exposing the hardcoded secret!
		"database_path": "./app.db",
		"admin_creds":   hardcodedAdmin, //  Exposing admin credentials!
		"server_time":   time.Now().String(),
		"goroutines":    "not available", // would use runtime.NumGoroutine() in real code
	}

	json.NewEncoder(w).Encode(info)
}

func getHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return name
}

// =============================================================================
// A10: Server-Side Request Forgery (SSRF)
// =============================================================================
// Example: /api/proxy?url=http://169.254.169.254/latest/meta-data/
func proxyHandler(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")

	if targetURL == "" {
		http.Error(w, "url parameter required", http.StatusBadRequest)
		return
	}

	// A10: No URL validation - can access internal services
	// No allowlist, no blocklist, no URL scheme validation
	// Can access: localhost, internal IPs, cloud metadata endpoints

	client := &http.Client{
		// A10: No timeout - SSRF can be used for slow loris attacks
		Timeout: 30 * time.Second,
	}

	resp, err := client.Get(targetURL)
	if err != nil {
		// A05: Stack trace exposure
		http.Error(w, fmt.Sprintf("Proxy error: %v", err), http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	w.Header().Set("Content-Type", "text/plain")
	w.Write(body)
}

// =============================================================================
// Health check - minimal
// =============================================================================
func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "ok",
		"version": "vulnerable-1.0",
	})
}

// =============================================================================
// A03: Incomplete SQL escaping - this is NOT real protection!
// =============================================================================
// This escape function is intentionally incomplete and doesn't prevent
// all SQL injection attacks. It only escapes single quotes.
func escapeSQL(input string) string {
	//  This is NOT real SQL injection protection!
	// Only replaces ' with '' - doesn't handle:
	// - Backslash escapes
	// - Unicode injections
	// - Second-order injections
	// - UNION attacks
	// - Boolean-based blind injection
	return strings.ReplaceAll(input, "'", "''")
}

// =============================================================================
// Base64 helpers for fake JWT
// =============================================================================
func base64Encode(data string) string {
	import64 := func(b []byte) string {
		const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		result := make([]byte, 0, 4*((len(b)+2)/3))
		for i := 0; i < len(b); i += 3 {
			var val int
			if i+0 < len(b) {
				val = int(b[i]) << 16
			}
			if i+1 < len(b) {
				val |= int(b[i+1]) << 8
			}
			if i+2 < len(b) {
				val |= int(b[i+2])
			}
			result = append(result, chars[(val>>18)&0x3F])
			result = append(result, chars[(val>>12)&0x3F])
			if i+1 < len(b) {
				result = append(result, chars[(val>>6)&0x3F])
			} else {
				result = append(result, '=')
			}
			if i+2 < len(b) {
				result = append(result, chars[val&0x3F])
			} else {
				result = append(result, '=')
			}
		}
		return string(result)
	}
	return import64([]byte(data))
}

func base64Decode(data string) (string, error) {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	charIndex := func(c byte) int {
		if c == '=' {
			return 0
		}
		for i := 0; i < 64; i++ {
			if chars[i] == c {
				return i
			}
		}
		return -1
	}

	result := make([]byte, 0, 3*len(data)/4)
	for i := 0; i < len(data); i += 4 {
		if i+3 >= len(data) {
			break
		}
		a := charIndex(data[i])
		b := charIndex(data[i+1])
		c := charIndex(data[i+2])
		d := charIndex(data[i+3])
		if a < 0 || b < 0 || c < 0 || d < 0 {
			return "", fmt.Errorf("invalid base64 character")
		}
		val := (a << 18) | (b << 12) | (c << 6) | d
		result = append(result, byte((val>>16)&0xFF))
		if data[i+2] != '=' {
			result = append(result, byte((val>>8)&0xFF))
		}
		if data[i+3] != '=' {
			result = append(result, byte(val&0xFF))
		}
	}
	return string(result), nil
}

// bcrypt is imported but only used to avoid a compile error.
// Passwords are still stored in PLAIN TEXT - the import is misleading.
var _ = bcrypt.CompareHashAndPassword
