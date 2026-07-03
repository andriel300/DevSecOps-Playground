#!/bin/bash
# =============================================================================
# Setup Script
# =============================================================================
# Initializes the project environment and installs dependencies.
# =============================================================================

set -euo pipefail

echo "╔══════════════════════════════════════════════════════════╗"
echo "║     DevSecOps Playground - Setup Script                 ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Check prerequisites
echo "[*] Checking prerequisites..."

if ! command -v go &> /dev/null; then
    echo "[ERROR] Go is not installed. Please install Go 1.22+ first."
    exit 1
fi
echo "  [OK] Go $(go version | grep -oP 'go\S+' || go version)"

# Install Go security tools
echo ""
echo "[*] Installing security tools..."

if ! command -v gosec &> /dev/null; then
    echo "  Installing gosec (SAST)..."
    go install github.com/securego/gosec/v2/cmd/gosec@latest
fi
echo "  [OK] gosec $(gosec --version 2>/dev/null | head -1 || echo 'installed')"

if ! command -v govulncheck &> /dev/null; then
    echo "  Installing govulncheck (SCA)..."
    go install golang.org/x/vuln/cmd/govulncheck@latest
fi
echo "  [OK] govulncheck installed"

if ! command -v staticcheck &> /dev/null; then
    echo "  Installing staticcheck (linter)..."
    go install honnef.co/go/tools/cmd/staticcheck@latest
fi
echo "  [OK] staticcheck installed"

# Install Go dependencies
echo ""
echo "[*] Installing Go dependencies..."
go mod tidy
echo "  [OK] Dependencies installed"

# Make scripts executable
echo ""
echo "[*] Making scripts executable..."
chmod +x scripts/*.sh
echo "  [OK] Scripts are executable"

# Create .env from example if not exists
if [ ! -f .env ]; then
    echo ""
    echo "[*] Creating .env file from .env.example..."
    cp .env.example .env
    echo "  [OK] .env created"
fi

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Setup complete!                                        ║"
echo "║                                                        ║"
echo "║  Quick Start:                                          ║"
echo "║    make run-vulnerable   # Start vulnerable API         ║"
echo "║    make run-remediated   # Start remediated API         ║"
echo "║    bash scripts/scan.sh  # Run security scans           ║"
echo "╚══════════════════════════════════════════════════════════╝"
