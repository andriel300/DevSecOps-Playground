// =============================================================================
// Remediated: Database Layer
// =============================================================================
// All queries use parameterized statements to prevent SQL injection.
// Passwords are hashed with bcrypt before storage.
// Uses connection pooling with secure defaults.

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

// Database wraps sql.DB with domain-specific methods.
type Database struct {
	conn *sql.DB
}

// NewDatabase creates a new database connection and initializes the schema.
func NewDatabase(dbPath string) (*Database, error) {
	// Use WAL mode for better concurrency with parameterized DSN
	conn, err := sql.Open("sqlite3", fmt.Sprintf("%s?_journal_mode=WAL&_timeout=5000", dbPath))
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Secure connection pool settings
	conn.SetMaxOpenConns(25)                 // Limit concurrent connections
	conn.SetMaxIdleConns(5)                  // Limit idle connections
	conn.SetConnMaxLifetime(5 * time.Minute) // Recycle connections
	conn.SetConnMaxIdleTime(1 * time.Minute) // Close idle connections

	db := &Database{conn: conn}

	if err := db.initSchema(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	if err := db.seedData(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to seed data: %w", err)
	}

	return db, nil
}

// Close closes the database connection.
func (db *Database) Close() error {
	return db.conn.Close()
}

// initSchema creates tables using parameterized DDL statements.
func (db *Database) initSchema() error {
	schema := `
		CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			email TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			balance REAL NOT NULL DEFAULT 0.0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		CREATE TABLE IF NOT EXISTS products (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			description TEXT,
			price REAL NOT NULL,
			category TEXT NOT NULL DEFAULT 'general',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
	`

	_, err := db.conn.Exec(schema)
	if err != nil {
		return fmt.Errorf("schema creation failed: %w", err)
	}
	return nil
}

// seedData inserts initial data with hashed passwords.
func (db *Database) seedData() error {
	// Check if data already exists
	var count int
	err := db.conn.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	if err != nil {
		return fmt.Errorf("failed to check user count: %w", err)
	}
	if count > 0 {
		return nil // Already seeded
	}

	// Seed users with bcrypt-hashed passwords
	users := []struct {
		username, password, email, role string
		balance                         float64
	}{
		{"admin", "Admin@12345", "admin@example.com", "admin", 10000.0},
		{"user1", "User@12345", "user1@example.com", "user", 500.0},
		{"user2", "User@67890", "user2@example.com", "user", 250.0},
		{"dev", "Dev@12345", "dev@example.com", "developer", 100.0},
	}

	// Parameterized insert for users
	userStmt, err := db.conn.Prepare(`
		INSERT OR IGNORE INTO users (username, password_hash, email, role, balance)
		VALUES (?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("failed to prepare user insert: %w", err)
	}
	defer userStmt.Close()

	for _, u := range users {
		hash, err := bcrypt.GenerateFromPassword([]byte(u.password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("failed to hash password for user %s: %w", u.username, err)
		}
		_, err = userStmt.Exec(u.username, string(hash), u.email, u.role, u.balance)
		if err != nil {
			return fmt.Errorf("failed to insert user %s: %w", u.username, err)
		}
	}

	// Seed products with parameterized insert
	products := []struct {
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

	productStmt, err := db.conn.Prepare(`
		INSERT OR IGNORE INTO products (name, description, price, category)
		VALUES (?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("failed to prepare product insert: %w", err)
	}
	defer productStmt.Close()

	for _, p := range products {
		_, err = productStmt.Exec(p.name, p.description, p.price, p.category)
		if err != nil {
			return fmt.Errorf("failed to insert product %s: %w", p.name, err)
		}
	}

	return nil
}

// =============================================================================
// User queries (parameterized)
// =============================================================================

// GetUserByID retrieves a user by ID using parameterized queries.
func (db *Database) GetUserByID(id int) (*User, error) {
	// Parameterized query - no SQL injection possible
	query := `SELECT id, username, password_hash, email, role, balance, created_at FROM users WHERE id = ?`

	row := db.conn.QueryRow(query, id)

	var u User
	var passwordHash string
	err := row.Scan(&u.ID, &u.Username, &passwordHash, &u.Email, &u.Role, &u.Balance, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("user not found")
		}
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	u.passwordHash = passwordHash

	return &u, nil
}

// GetUserByUsername retrieves a user by username using parameterized queries.
func (db *Database) GetUserByUsername(username string) (*User, error) {
	query := `SELECT id, username, password_hash, email, role, balance, created_at FROM users WHERE username = ?`

	row := db.conn.QueryRow(query, username)

	var u User
	var passwordHash string
	err := row.Scan(&u.ID, &u.Username, &passwordHash, &u.Email, &u.Role, &u.Balance, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("user not found")
		}
		return nil, fmt.Errorf("failed to query user by username: %w", err)
	}
	u.passwordHash = passwordHash

	return &u, nil
}

// GetAllUsers retrieves all users.
func (db *Database) GetAllUsers() ([]User, error) {
	query := `SELECT id, username, password_hash, email, role, balance, created_at FROM users ORDER BY id`

	rows, err := db.conn.Query(query)
	if err != nil {
		return nil, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		var passwordHash string
		err := rows.Scan(&u.ID, &u.Username, &passwordHash, &u.Email, &u.Role, &u.Balance, &u.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan user: %w", err)
		}
		u.passwordHash = passwordHash
		users = append(users, u)
	}

	return users, rows.Err()
}

// CreateUser inserts a new user with a bcrypt-hashed password.
func (db *Database) CreateUser(username, password, email string) (*User, error) {
	// Hash password with bcrypt before storage
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Parameterized insert
	result, err := db.conn.Exec(
		`INSERT INTO users (username, password_hash, email, role, balance) VALUES (?, ?, ?, 'user', 0.0)`,
		username, string(hash), email,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	id, _ := result.LastInsertId()
	return db.GetUserByID(int(id))
}

// AuthenticateUser verifies credentials and returns the user.
func (db *Database) AuthenticateUser(username, password string) (*User, error) {
	// Parameterized query
	query := `SELECT id, username, password_hash, email, role, balance, created_at FROM users WHERE username = ?`

	row := db.conn.QueryRow(query, username)

	var u User
	var passwordHash string
	err := row.Scan(&u.ID, &u.Username, &passwordHash, &u.Email, &u.Role, &u.Balance, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("invalid credentials")
		}
		return nil, fmt.Errorf("authentication error: %w", err)
	}

	// Constant-time password comparison with bcrypt
	err = bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password))
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	u.passwordHash = passwordHash
	return &u, nil
}

// =============================================================================
// Product queries (parameterized)
// =============================================================================

// GetProductByID retrieves a product by ID using parameterized queries.
func (db *Database) GetProductByID(id int) (*Product, error) {
	// Parameterized query
	query := `SELECT id, name, description, price, category, created_at FROM products WHERE id = ?`

	row := db.conn.QueryRow(query, id)

	var p Product
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category, &p.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("product not found")
		}
		return nil, fmt.Errorf("failed to query product: %w", err)
	}

	return &p, nil
}

// GetAllProducts retrieves all products, optionally filtered by category.
func (db *Database) GetAllProducts(category string) ([]Product, error) {
	var query string
	var rows *sql.Rows
	var err error

	if category != "" {
		// Parameterized query with filter
		query = `SELECT id, name, description, price, category, created_at FROM products WHERE category = ? ORDER BY id`
		rows, err = db.conn.Query(query, category)
	} else {
		query = `SELECT id, name, description, price, category, created_at FROM products ORDER BY id`
		rows, err = db.conn.Query(query)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to query products: %w", err)
	}
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category, &p.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan product: %w", err)
		}
		products = append(products, p)
	}

	return products, rows.Err()
}

// CreateProduct inserts a new product.
func (db *Database) CreateProduct(name, description string, price float64, category string) (*Product, error) {
	result, err := db.conn.Exec(
		`INSERT INTO products (name, description, price, category) VALUES (?, ?, ?, ?)`,
		name, description, price, category,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create product: %w", err)
	}

	id, _ := result.LastInsertId()
	return db.GetProductByID(int(id))
}

// SearchProducts searches products by name or description using parameterized query.
func (db *Database) SearchProducts(query string) ([]Product, error) {
	// Parameterized query - even with LIKE, no SQL injection possible
	// because the parameter is bound, not interpolated
	searchPattern := "%" + query + "%"

	sqlQuery := `SELECT id, name, description, price, category, created_at FROM products
		WHERE name LIKE ? OR description LIKE ? ORDER BY id`

	rows, err := db.conn.Query(sqlQuery, searchPattern, searchPattern)
	if err != nil {
		return nil, fmt.Errorf("failed to search products: %w", err)
	}
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Price, &p.Category, &p.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan product: %w", err)
		}
		products = append(products, p)
	}

	return products, rows.Err()
}
