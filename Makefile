.PHONY: all setup build-vulnerable build-remediated run-vulnerable run-remediated \
        clean test security-sast security-sca security-trivy security-semgrep security-all \
        dast-sqlmap docs help

# =============================================================================
# Variables
# =============================================================================
PORT_VULN ?= 8080
PORT_REM  ?= 8081
DB_PATH   ?= ./app.db

# =============================================================================
# Default target
# =============================================================================
all: setup build-vulnerable build-remediated
	@echo "[OK] All builds complete!"
	@echo "   Run 'make run-vulnerable' for the vulnerable API (port $(PORT_VULN))"
	@echo "   Run 'make run-remediated' for the remediated API (port $(PORT_REM))"

# =============================================================================
# Setup
# =============================================================================
setup:
	@echo " Installing dependencies..."
	go mod tidy
	@echo "[OK] Dependencies installed"

# =============================================================================
# Build
# =============================================================================
build-vulnerable:
	@echo " Building vulnerable API..."
	go build -o /tmp/vulnerable-api ./vulnerable
	@echo "[OK] Vulnerable API built"

build-remediated:
	@echo " Building remediated API..."
	go build -o /tmp/remediated-api ./remediated
	@echo "[OK] Remediated API built"

# =============================================================================
# Run
# =============================================================================
run-vulnerable:
	@echo " Running vulnerable API on :$(PORT_VULN)..."
	PORT=$(PORT_VULN) JWT_SECRET=super-secret-key go run ./vulnerable

run-remediated:
	@echo " Running remediated API on :$(PORT_REM)..."
	PORT=$(PORT_REM) JWT_SECRET=change-me-in-production-use-a-long-random-string \
		DATABASE_PATH=$(DB_PATH) go run ./remediated

# =============================================================================
# Security Scanning
# =============================================================================
security-sast:
	@echo " Running SAST with gosec..."
	gosec -fmt=json -out=reports/sast-gosec.json ./...
	@echo "   Report: reports/sast-gosec.json"
	@echo ""
	@echo " Running SAST with staticcheck..."
	staticcheck -f json ./... > reports/sast-staticcheck.json 2>/dev/null || true
	@echo "   Report: reports/sast-staticcheck.json"

security-sca:
	@echo " Running SCA with govulncheck..."
	govulncheck ./... > reports/sca-govulncheck.txt 2>&1 || true
	@echo "   Report: reports/sca-govulncheck.txt"

security-trivy:
	@echo " Running Trivy filesystem scan..."
	mkdir -p reports
	trivy fs --severity HIGH,CRITICAL --format table --output reports/trivy-report.txt . 2>&1 || true
	@echo "   Report: reports/trivy-report.txt"

security-semgrep:
	@echo " Running Semgrep with custom rules..."
	bash scripts/semgrep-run.sh
	@echo "   Reports saved to reports/semgrep-*.json"

security-all: reports security-sast security-sca security-trivy security-semgrep
	@echo "[OK] All security scans complete! See reports/ directory."

# =============================================================================
# DAST (Dynamic Application Security Testing)
# =============================================================================
dast-quick:
	@echo " Running DAST quick tests against vulnerable API..."
	@echo "   First, run 'make run-vulnerable' in another terminal."
	@echo "   Then run: bash scripts/test-endpoints.sh http://localhost:$(PORT_VULN)"

dast-full:
	@echo " Running full DAST scan..."
	@echo "   Run 'make run-vulnerable' in another terminal, then:"
	@echo "   trivy fs --security-checks=vuln,config ."

# =============================================================================
# Test
# =============================================================================
test:
	@echo " Running tests..."
	go test ./... -v -count=1 2>&1 || true

# =============================================================================
# Clean
# =============================================================================
clean:
	@echo " Cleaning..."
	rm -rf vulnerable/vulnerable remediated/remediated
	rm -rf reports/
	rm -f *.db *.sqlite *.sqlite3
	@echo "[OK] Clean complete"

# =============================================================================
# Reports directory
# =============================================================================
reports:
	mkdir -p reports

# =============================================================================
# Help
# =============================================================================
help:
	@echo "DevSecOps Playground - Makefile"
	@echo "================================"
	@echo "Setup & Build:"
	@echo "  make all              - Setup + build both versions"
	@echo "  make setup            - Install dependencies"
	@echo ""
	@echo "Run:"
	@echo "  make run-vulnerable   - Start vulnerable API on :$(PORT_VULN)"
	@echo "  make run-remediated   - Start remediated API on :$(PORT_REM)"
	@echo ""
	@echo "Security Scanning:"
	@echo "  make security-sast    - SAST with gosec + staticcheck"
	@echo "  make security-sca     - SCA with govulncheck"
	@echo "  make security-trivy   - Trivy filesystem scan"
	@echo "  make security-semgrep - Custom Semgrep rules (OWASP-focused)"
	@echo "  make security-all     - Run ALL security scans"
	@echo ""
	@echo "Testing:"
	@echo "  make test             - Run Go tests"
	@echo "  make dast-quick       - DAST quick tests"
	@echo ""
	@echo "Clean:"
	@echo "  make clean            - Remove binaries and reports"
