// =============================================================================
// Remediated: DTOs with Input Validation
// =============================================================================
// All API inputs are validated with strict rules.
// Uses struct field tags for declarative validation rules.

package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Common validation errors
var (
	ErrInvalidUsername = errors.New("username must be 3-30 characters, alphanumeric and underscore only")
	ErrInvalidPassword = errors.New("password must be 8-128 characters with at least 1 uppercase, 1 lowercase, and 1 number")
	ErrInvalidEmail    = errors.New("invalid email format")
	ErrInvalidName     = errors.New("name must be 1-100 characters")
	ErrInvalidPrice    = errors.New("price must be greater than zero")
	ErrInvalidCategory = errors.New("category must be 1-50 characters")
	ErrMissingField    = errors.New("required field is missing")
)

// Validation patterns
var (
	usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{3,30}$`)
	emailRegex    = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
)

// =============================================================================
// CreateUserRequest
// =============================================================================

// CreateUserRequest validates user registration input.
type CreateUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Email    string `json:"email"`
}

func (r *CreateUserRequest) Validate() error {
	var errs []string

	// Username validation
	if r.Username == "" {
		errs = append(errs, "username is required")
	} else if !usernameRegex.MatchString(r.Username) {
		errs = append(errs, ErrInvalidUsername.Error())
	}

	// Password validation: 8+ chars, uppercase, lowercase, digit
	if r.Password == "" {
		errs = append(errs, "password is required")
	} else if len(r.Password) < 8 || len(r.Password) > 128 {
		errs = append(errs, "password must be between 8 and 128 characters")
	} else {
		var hasUpper, hasLower, hasDigit bool
		for _, ch := range r.Password {
			switch {
			case ch >= 'A' && ch <= 'Z':
				hasUpper = true
			case ch >= 'a' && ch <= 'z':
				hasLower = true
			case ch >= '0' && ch <= '9':
				hasDigit = true
			}
		}
		if !hasUpper || !hasLower || !hasDigit {
			errs = append(errs, ErrInvalidPassword.Error())
		}
	}

	// Email validation
	if r.Email == "" {
		errs = append(errs, "email is required")
	} else if !emailRegex.MatchString(r.Email) {
		errs = append(errs, ErrInvalidEmail.Error())
	}

	if len(errs) > 0 {
		return fmt.Errorf("validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Sanitize removes leading/trailing whitespace from string fields.
func (r *CreateUserRequest) Sanitize() {
	r.Username = strings.TrimSpace(r.Username)
	r.Email = strings.TrimSpace(strings.ToLower(r.Email))
	// Password is NOT trimmed - we preserve intentional whitespace
}

// =============================================================================
// LoginRequest
// =============================================================================

// LoginRequest validates login credentials.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (r *LoginRequest) Validate() error {
	var errs []string

	if r.Username == "" {
		errs = append(errs, "username is required")
	}
	if r.Password == "" {
		errs = append(errs, "password is required")
	}

	if len(errs) > 0 {
		return fmt.Errorf("validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// =============================================================================
// CreateProductRequest
// =============================================================================

// CreateProductRequest validates product creation input.
type CreateProductRequest struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Price       float64 `json:"price"`
	Category    string  `json:"category"`
}

func (r *CreateProductRequest) Validate() error {
	var errs []string

	if r.Name == "" {
		errs = append(errs, "name is required")
	} else if len(r.Name) > 100 {
		errs = append(errs, ErrInvalidName.Error())
	} else if len(r.Name) < 1 {
		errs = append(errs, ErrInvalidName.Error())
	}

	if len(r.Description) > 1000 {
		errs = append(errs, "description must be under 1000 characters")
	}

	if r.Price <= 0 {
		errs = append(errs, ErrInvalidPrice.Error())
	}

	if len(r.Category) > 50 {
		errs = append(errs, ErrInvalidCategory.Error())
	}

	if len(errs) > 0 {
		return fmt.Errorf("validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// =============================================================================
// SearchRequest
// =============================================================================

// SearchRequest validates search queries.
type SearchRequest struct {
	Query string `json:"q"`
}

func (r *SearchRequest) Validate() error {
	if r.Query == "" {
		return errors.New("search query is required")
	}
	if len(r.Query) > 100 {
		return errors.New("search query must be under 100 characters")
	}
	return nil
}

// =============================================================================
// API Response helpers
// =============================================================================

// APIError represents a structured error response.
type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

func (e APIError) Error() string {
	return fmt.Sprintf("API error %d: %s", e.Code, e.Message)
}

// NewValidationError creates a validation error response.
func NewValidationError(detail string) APIError {
	return APIError{
		Code:    400,
		Message: "Validation error",
		Detail:  detail,
	}
}

// NewNotFoundError creates a not found error response.
func NewNotFoundError(resource string) APIError {
	return APIError{
		Code:    404,
		Message: fmt.Sprintf("%s not found", resource),
	}
}

// NewInternalError creates a generic internal error (no details leaked).
func NewInternalError() APIError {
	return APIError{
		Code:    500,
		Message: "Internal server error",
	}
}

// NewUnauthorizedError creates an unauthorized error response.
func NewUnauthorizedError(detail string) APIError {
	return APIError{
		Code:    401,
		Message: "Unauthorized",
		Detail:  detail,
	}
}
