#!/bin/bash
# =============================================================================
# DevSecOps Playground - Security Scanning Script
# =============================================================================
# This script runs multiple security scanning tools against the Go codebase.
# It demonstrates SAST, SCA, and container scanning in a CI-like pipeline.
#
# Usage:
#   bash scripts/scan.sh              # Run all scans
#   bash scripts/scan.sh sast         # Run only SAST
#   bash scripts/scan.sh sca          # Run only SCA
#   bash scripts/scan.sh trivy        # Run only Trivy filesystem scan
# =============================================================================

set -euo pipefail

# Add GOPATH/bin to PATH for locally installed tools
export PATH="$(go env GOPATH)/bin:$PATH"

REPORTS_DIR="reports"
mkdir -p "$REPORTS_DIR"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

run_sast() {
    echo -e "\n${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}   SAST - Static Application Security Testing${NC}"
    echo -e "${CYAN}  Tool: gosec${NC}"
    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}\n"

    echo -e "${YELLOW}[*] Running gosec on vulnerable/...${NC}"
    gosec -fmt=json -out="$REPORTS_DIR/sast-vulnerable.json" ./vulnerable/ 2>&1 || true
    gosec -fmt=table -out="$REPORTS_DIR/sast-vulnerable-table.txt" ./vulnerable/ 2>&1 || true
    echo -e "${GREEN}[OK] gosec scan complete for vulnerable/${NC}"

    echo -e "\n${YELLOW}[*] Running gosec on remediated/...${NC}"
    gosec -fmt=json -out="$REPORTS_DIR/sast-remediated.json" ./remediated/ 2>&1 || true
    gosec -fmt=table -out="$REPORTS_DIR/sast-remediated-table.txt" ./remediated/ 2>&1 || true
    echo -e "${GREEN}[OK] gosec scan complete for remediated/${NC}"

    # Summary
    echo -e "\n${YELLOW}[*] Vulnerability Count Summary (gosec):${NC}"
    VULN_COUNT=$(cat "$REPORTS_DIR/sast-vulnerable.json" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('Issues',[])))" 2>/dev/null || echo "N/A")
    REM_COUNT=$(cat "$REPORTS_DIR/sast-remediated.json" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('Issues',[])))" 2>/dev/null || echo "N/A")
    echo -e "  Vulnerable API:  ${RED}$VULN_COUNT issues${NC}"
    echo -e "  Remediated API: ${GREEN}$REM_COUNT issues${NC}"
    echo -e "\n  Reports saved to: $REPORTS_DIR/"
}

run_sca() {
    echo -e "\n${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}   SCA - Software Composition Analysis${NC}"
    echo -e "${CYAN}  Tool: govulncheck${NC}"
    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}\n"

    echo -e "${YELLOW}[*] Running govulncheck...${NC}"
    govulncheck ./... > "$REPORTS_DIR/sca-report.txt" 2>&1 || true
    echo -e "${GREEN}[OK] govulncheck scan complete${NC}"

    echo -e "\n${YELLOW}[*] Vulnerable dependencies found:${NC}"
    cat "$REPORTS_DIR/sca-report.txt" 2>/dev/null || echo "  No report generated."
    echo -e "\n  Report saved to: $REPORTS_DIR/sca-report.txt"
}

run_trivy() {
    echo -e "\n${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}   Trivy - Comprehensive Vulnerability Scanner${NC}"
    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}\n"

    echo -e "${YELLOW}[*] Running Trivy filesystem scan...${NC}"
    trivy fs --severity HIGH,CRITICAL --format table \
        --output "$REPORTS_DIR/trivy-report.txt" . 2>&1 || true
    echo -e "${GREEN}[OK] Trivy scan complete${NC}"

    echo -e "\n${YELLOW}[*] Trivy vulnerability summary:${NC}"
    cat "$REPORTS_DIR/trivy-report.txt" 2>/dev/null | tail -20 || echo "  No report generated."
    echo -e "\n  Report saved to: $REPORTS_DIR/trivy-report.txt"
}

run_dast() {
    echo -e "\n${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}   DAST - Dynamic Application Security Testing${NC}"
    echo -e "${CYAN}  Testing against the running API${NC}"
    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}\n"

    BASE_URL="${1:-http://localhost:8080}"

    echo -e "${YELLOW}[*] DAST Quick Tests against $BASE_URL${NC}"
    echo ""

    # Test 1: Check if API is responding
    echo -n "[1] Health check... "
    if curl -sf "$BASE_URL/api/health" > /dev/null 2>&1; then
        echo -e "${GREEN}PASS${NC}"
    else
        echo -e "${RED}FAIL - API not responding${NC}"
        return 1
    fi

    # Test 2: SQL Injection attempt on products
    echo -n "[2] SQL Injection test (products)... "
    RESPONSE=$(curl -s "$BASE_URL/api/products?category=electronics'%20UNION%20SELECT%20*%20FROM%20users--")
    if echo "$RESPONSE" | grep -qi "error\|exception\|sql"; then
        echo -e "${RED}VULNERABLE - SQL injection might be possible${NC}"
    else
        echo -e "${GREEN}SECURE${NC}"
    fi

    # Test 3: SQL Injection via ID parameter
    echo -n "[3] SQL Injection test (ID parameter)... "
    RESPONSE=$(curl -s "$BASE_URL/api/products/1%20UNION%20SELECT%20*%20FROM%20users--")
    if echo "$RESPONSE" | grep -qi "error\|exception\|sql\|admin\|password"; then
        echo -e "${RED}VULNERABLE - SQL injection might be possible${NC}"
    else
        echo -e "${GREEN}SECURE${NC}"
    fi

    # Test 4: Search endpoint SQL injection
    echo -n "[4] Search SQL Injection test... "
    RESPONSE=$(curl -s -G "$BASE_URL/api/search" --data-urlencode "q=' UNION SELECT username, password, email, role, id FROM users--")
    if echo "$RESPONSE" | grep -qi "error\|exception\|sql\|admin"; then
        echo -e "${RED}POSSIBLY VULNERABLE${NC}"
    else
        echo -e "${GREEN}SECURE${NC}"
    fi

    # Test 5: Check security headers
    echo -n "[5] Security headers... "
    HEADERS=$(curl -sI "$BASE_URL/api/health" 2>/dev/null)
    if echo "$HEADERS" | grep -qi "X-Content-Type-Options"; then
        echo -e "${GREEN}PRESENT${NC}"
    else
        echo -e "${YELLOW}MISSING${NC}"
    fi

    # Test 6: Check for stack trace exposure
    echo -n "[6] Error handling (stack trace)... "
    RESPONSE=$(curl -s "$BASE_URL/api/users/99999" 2>/dev/null)
    if echo "$RESPONSE" | grep -qi "error\|stack\|file:\|line:"; then
        echo -e "${RED}VULNERABLE - Stack trace exposed${NC}"
    else
        echo -e "${GREEN}SECURE${NC}"
    fi

    # Test 7: CORS headers
    echo -n "[7] CORS policy... "
    CORS_HEADERS=$(curl -sI -H "Origin: https://evil.com" "$BASE_URL/api/health" 2>/dev/null)
    if echo "$CORS_HEADERS" | grep -qi "Access-Control-Allow-Origin: \*"; then
        echo -e "${RED}PERMISSIVE - All origins allowed${NC}"
    else
        echo -e "${GREEN}RESTRICTED${NC}"
    fi

    # Test 8: Weak password registration
    echo -n "[8] Password policy... "
    RESPONSE=$(curl -s -X POST "$BASE_URL/api/register" \
        -H "Content-Type: application/json" \
        -d '{"username":"test123","password":"abc","email":"test@test.com"}')
    if echo "$RESPONSE" | grep -qi "success\|created"; then
        echo -e "${RED}WEAK - No password policy${NC}"
    else
        echo -e "${GREENICT - Password policy enforced${NC}"
    fi

    echo ""
    echo -e "${CYAN}DAST quick tests complete!${NC}"
}

# =============================================================================
# Main
# =============================================================================

echo -e "${CYAN}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║     DevSecOps Playground - Security Scanning Pipeline   ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════╝${NC}"

MODE="${1:-all}"

case "$MODE" in
    sast)
        run_sast
        ;;
    sca)
        run_sca
        ;;
    trivy)
        run_trivy
        ;;
    dast)
        run_dast "${2:-http://localhost:8080}"
        ;;
    all)
        run_sast
        run_sca
        run_trivy
        echo -e "\n${GREEN}══════════════════════════════════════════════════════════${NC}"
        echo -e "${GREEN}  All security scans complete!${NC}"
        echo -e "${GREEN}  Reports available in: $REPORTS_DIR/${NC}"
        echo -e "${GREEN}══════════════════════════════════════════════════════════${NC}"
        ;;
    *)
        echo "Usage: $0 [sast|sca|trivy|dast|all]"
        exit 1
        ;;
esac
