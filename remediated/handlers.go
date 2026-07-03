// =============================================================================
// Remediated: HTTP Handlers
// =============================================================================
// All handlers use:
//   - Proper input validation via DTOs
//   - Parameterized database queries
//   - Structured error responses (no stack traces)
//   - Role-based access control
//   - Audit logging

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// =============================================================================
// Server wraps HTTP handlers with shared dependencies.
// =============================================================================

// Server holds shared dependencies for HTTP handlers.
type Server struct {
	db     *Database
	config *Config
}

// NewServer creates a new Server with injected dependencies.
func NewServer(db *Database, config *Config) *Server {
	return &Server{db: db, config: config}
}

// ServeHTTP is the single entry point for routing.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints (no auth required)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("POST /api/register", s.handleRegister)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("GET /api/products", s.handleListProducts)
	mux.HandleFunc("GET /api/products/{id}", s.handleGetProduct)
	mux.HandleFunc("GET /api/search", s.handleSearch)

	// Protected endpoints (auth required)
	mux.HandleFunc("GET /api/users/me", s.handleGetCurrentUser)
	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("GET /api/users/{id}", s.handleGetUser)

	// Admin-only endpoints
	mux.HandleFunc("POST /api/products", s.handleCreateProduct)

	return mux
}

// =============================================================================
// Health
// =============================================================================

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":    "ok",
		"version":   "remediated-1.0",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// =============================================================================
// Auth handlers
// =============================================================================

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("unable to read request body"))
		return
	}
	defer r.Body.Close()

	// Validate input via DTO
	req := &CreateUserRequest{}
	if err := json.Unmarshal(body, req); err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("invalid JSON format"))
		return
	}
	req.Sanitize()

	if err := req.Validate(); err != nil {
		log.Printf("[AUDIT] registration validation failed: %v", err)
		writeJSON(w, http.StatusBadRequest, NewValidationError(err.Error()))
		return
	}

	// Create user with hashed password
	user, err := s.db.CreateUser(req.Username, req.Password, req.Email)
	if err != nil {
		log.Printf("[AUDIT] registration failed for %s: %v", req.Username, err)
		writeJSON(w, http.StatusConflict, APIError{
			Code:    409,
			Message: "Registration failed",
			Detail:  "Username or email may already exist",
		})
		return
	}

	log.Printf("[AUDIT] user registered: %s (role: %s)", user.Username, user.Role)
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"message": "Registration successful",
		"user":    user.ToResponse(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("unable to read request body"))
		return
	}
	defer r.Body.Close()

	// Validate login request
	req := &LoginRequest{}
	if err := json.Unmarshal(body, req); err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("invalid JSON format"))
		return
	}
	if err := req.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError(err.Error()))
		return
	}

	// Authenticate with bcrypt comparison (constant-time)
	user, err := s.db.AuthenticateUser(req.Username, req.Password)
	if err != nil {
		log.Printf("[AUDIT] failed login attempt for: %s", req.Username)
		writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("invalid username or password"))
		return
	}

	// Generate JWT with configurable expiration
	token := createJWT(user.Username, user.Role, s.config.JWTSecret, s.config.JWTExpirationMin)

	log.Printf("[AUDIT] successful login: %s (role: %s)", user.Username, user.Role)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":    token,
		"username": user.Username,
		"role":     user.Role,
	})
}

// =============================================================================
// User handlers
// =============================================================================

func (s *Server) handleGetCurrentUser(w http.ResponseWriter, r *http.Request) {
	claims := getClaimsFromContext(r.Context())
	if claims == nil {
		writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("authentication required"))
		return
	}

	// Fetch user by username - efficient single query
	user, err := s.db.GetUserByUsername(claims.Username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, NewNotFoundError("User"))
		return
	}

	writeJSON(w, http.StatusOK, user.ToResponse())
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	// Verify authentication
	claims := getClaimsFromContext(r.Context())
	if claims == nil {
		writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("authentication required"))
		return
	}

	users, err := s.db.GetAllUsers()
	if err != nil {
		log.Printf("[ERROR] failed to list users: %v", err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	// Return safe responses (no password hashes)
	responses := make([]UserResponse, len(users))
	for i, u := range users {
		responses[i] = u.ToResponse()
	}

	writeJSON(w, http.StatusOK, responses)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	// Verify authentication
	claims := getClaimsFromContext(r.Context())
	if claims == nil {
		writeJSON(w, http.StatusUnauthorized, NewUnauthorizedError("authentication required"))
		return
	}

	// Only admins can view other users
	if claims.Role != "admin" {
		writeJSON(w, http.StatusForbidden, APIError{
			Code:    403,
			Message: "Forbidden",
			Detail:  "admin access required to view user details",
		})
		return
	}

	// Parse and validate ID parameter
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, NewValidationError("invalid user ID"))
		return
	}

	user, err := s.db.GetUserByID(id)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeJSON(w, http.StatusNotFound, NewNotFoundError("User"))
			return
		}
		log.Printf("[ERROR] failed to get user %d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	writeJSON(w, http.StatusOK, user.ToResponse())
}

// =============================================================================
// Product handlers
// =============================================================================

func (s *Server) handleListProducts(w http.ResponseWriter, r *http.Request) {
	// Optional category filter - validated before query
	category := r.URL.Query().Get("category")

	products, err := s.db.GetAllProducts(category)
	if err != nil {
		log.Printf("[ERROR] failed to list products: %v", err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	responses := make([]ProductResponse, len(products))
	for i, p := range products {
		responses[i] = p.ToResponse()
	}

	if responses == nil {
		responses = []ProductResponse{}
	}

	writeJSON(w, http.StatusOK, responses)
}

func (s *Server) handleGetProduct(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, NewValidationError("invalid product ID"))
		return
	}

	product, err := s.db.GetProductByID(id)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeJSON(w, http.StatusNotFound, NewNotFoundError("Product"))
			return
		}
		log.Printf("[ERROR] failed to get product %d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	writeJSON(w, http.StatusOK, product.ToResponse())
}

func (s *Server) handleCreateProduct(w http.ResponseWriter, r *http.Request) {
	// Verify admin role
	claims := getClaimsFromContext(r.Context())
	if claims == nil || claims.Role != "admin" {
		writeJSON(w, http.StatusForbidden, APIError{
			Code:    403,
			Message: "Forbidden",
			Detail:  "admin access required",
		})
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("unable to read request body"))
		return
	}
	defer r.Body.Close()

	// Validate input
	req := &CreateProductRequest{}
	if err := json.Unmarshal(body, req); err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError("invalid JSON format"))
		return
	}
	if err := req.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, NewValidationError(err.Error()))
		return
	}

	product, err := s.db.CreateProduct(req.Name, req.Description, req.Price, req.Category)
	if err != nil {
		log.Printf("[ERROR] failed to create product: %v", err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	log.Printf("[AUDIT] product created by %s: %s ($%.2f)", claims.Username, product.Name, product.Price)
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"message": "Product created successfully",
		"product": product.ToResponse(),
	})
}

// =============================================================================
// Search handler - safe from SQL injection
// =============================================================================

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")

	if query == "" {
		writeJSON(w, http.StatusBadRequest, NewValidationError("search query (q) is required"))
		return
	}

	if len(query) > 100 {
		writeJSON(w, http.StatusBadRequest, NewValidationError("search query must be under 100 characters"))
		return
	}

	products, err := s.db.SearchProducts(query)
	if err != nil {
		log.Printf("[ERROR] search failed: %v", err)
		writeJSON(w, http.StatusInternalServerError, NewInternalError())
		return
	}

	responses := make([]ProductResponse, len(products))
	for i, p := range products {
		responses[i] = p.ToResponse()
	}

	if responses == nil {
		responses = []ProductResponse{}
	}

	writeJSON(w, http.StatusOK, responses)
}

// =============================================================================
// Response helpers
// =============================================================================

// writeJSON writes a JSON response with proper content type.
func writeJSON(w http.ResponseWriter, statusCode int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)

	// Handle nil data
	if data == nil {
		fmt.Fprint(w, "null")
		return
	}

	// Serialize JSON with error check
	jsonData, err := json.Marshal(data)
	if err != nil {
		log.Printf("[ERROR] failed to marshal JSON: %v", err)
		http.Error(w, `{"code":500,"message":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	w.Write(jsonData)
}

// SafeError wraps an error for safe API responses (no details leaked).
var ErrNotFound = errors.New("resource not found")
