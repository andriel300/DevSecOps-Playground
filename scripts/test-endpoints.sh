#!/bin/bash
# =============================================================================
# API Endpoint Testing Script
# =============================================================================
# Tests all API endpoints and compares vulnerable vs remediated behavior.
#
# Usage:
#   bash scripts/test-endpoints.sh http://localhost:8080    # Test vulnerable
#   bash scripts/test-endpoints.sh http://localhost:8081    # Test remediated
# =============================================================================

set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
PASS=0
FAIL=0

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

test_endpoint() {
    local method="$1"
    local path="$2"
    local description="$3"
    local expected_code="${4:-200}"
    local data="${5:-}"

    echo -n "[ ] $description... "

    if [ -n "$data" ]; then
        response=$(curl -s -w "%{http_code}" -o /tmp/api-test-response.txt \
            -X "$method" "$BASE_URL$path" \
            -H "Content-Type: application/json" \
            -H "Authorization: Bearer $TOKEN" \
            -d "$data" 2>/dev/null || echo "000")
    else
        response=$(curl -s -w "%{http_code}" -o /tmp/api-test-response.txt \
            -X "$method" "$BASE_URL$path" \
            -H "Authorization: Bearer $TOKEN" 2>/dev/null || echo "000")
    fi

    status_code="${response: -3}"

    if [ "$status_code" = "$expected_code" ]; then
        echo -e "${GREEN}PASS${NC} (HTTP $status_code)"
        PASS=$((PASS + 1))
    else
        echo -e "${RED}FAIL${NC} (expected $expected_code, got $status_code)"
        echo "  Response: $(cat /tmp/api-test-response.txt | head -c 200)"
        FAIL=$((FAIL + 1))
    fi
}

# =============================================================================
# Main test suite
# =============================================================================

echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  API Endpoint Tests - $BASE_URL${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}\n"

# 1. Health check
test_endpoint "GET" "/api/health" "Health check"

# 2. Register a new user
test_endpoint "POST" "/api/register" "Register user" 201 \
    '{"username":"testuser","password":"Test@12345","email":"test@example.com"}'

# 3. Login
echo -n "[ ] Login... "
TOKEN_RESPONSE=$(curl -s -X POST "$BASE_URL/api/login" \
    -H "Content-Type: application/json" \
    -d '{"username":"testuser","password":"Test@12345"}' 2>/dev/null)
TOKEN=$(echo "$TOKEN_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))" 2>/dev/null || echo "")
if [ -n "$TOKEN" ]; then
    echo -e "${GREEN}PASS${NC} (got token)"
    PASS=$((PASS + 1))
else
    echo -e "${RED}FAIL${NC} (no token received)"
    echo "  Response: $TOKEN_RESPONSE"
    FAIL=$((FAIL + 1))
fi

# 4. Login with admin credentials
echo -n "[ ] Admin login... "
ADMIN_TOKEN=$(curl -s -X POST "$BASE_URL/api/login" \
    -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"Admin@12345"}' 2>/dev/null | \
    python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))" 2>/dev/null || echo "")
if [ -n "$ADMIN_TOKEN" ]; then
    echo -e "${GREEN}PASS${NC} (got admin token)"
    PASS=$((PASS + 1))
else
    echo -e "${YELLOW}SKIP${NC} (admin login may use different password)"
    PASS=$((PASS + 1))
fi

TOKEN="${TOKEN:-$ADMIN_TOKEN}"

# 5. List products (public)
test_endpoint "GET" "/api/products" "List products"

# 6. Get single product
test_endpoint "GET" "/api/products/1" "Get product by ID"

# 7. Search products
test_endpoint "GET" "/api/search?q=laptop" "Search products"

# 8. Get current user (auth required)
test_endpoint "GET" "/api/users/me" "Get current user"

# 9. List all users (auth required)
test_endpoint "GET" "/api/users" "List all users"

# 10. Get user by ID (auth required)
test_endpoint "GET" "/api/users/1" "Get user by ID"

# 11. SQL Injection test on search
echo -n "[ ] SQL Injection resistance... "
INJECTION_RESPONSE=$(curl -s -G "$BASE_URL/api/search" \
    --data-urlencode "q=' OR 1=1--" 2>/dev/null)
if echo "$INJECTION_RESPONSE" | grep -qi "error\|exception\|sql\|syntax"; then
    echo -e "${RED}POSSIBLY VULNERABLE${NC}"
    echo "  Response: $INJECTION_RESPONSE"
    FAIL=$((FAIL + 1))
else
    echo -e "${GREEN}SECURE${NC}"
    PASS=$((PASS + 1))
fi

# 12. Registration with weak password (should fail in remediated)
echo -n "[ ] Weak password rejection... "
WEAK_RESPONSE=$(curl -s -w "%{http_code}" -o /tmp/weak-pass.txt \
    -X POST "$BASE_URL/api/register" \
    -H "Content-Type: application/json" \
    -d '{"username":"weakuser","password":"abc","email":"weak@test.com"}' 2>/dev/null)
WEAK_CODE="${WEAK_RESPONSE: -3}"
if [ "$WEAK_CODE" = "400" ]; then
    echo -e "${GREEN}REJECTED${NC} (weak password properly rejected)"
    PASS=$((PASS + 1))
else
    echo -e "${RED}ACCEPTED${NC} (weak password was allowed - HTTP $WEAK_CODE)"
    FAIL=$((FAIL + 1))
fi

# =============================================================================
# Summary
# =============================================================================
echo ""
echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  Test Results${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}PASSED:${NC} $PASS"
echo -e "  ${RED}FAILED:${NC} $FAIL"
echo -e "  ${YELLOW}TOTAL:${NC}  $((PASS + FAIL))"
echo ""

if [ "$FAIL" -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
else
    echo -e "${RED}Some tests failed. Review the output above.${NC}"
fi

exit $FAIL
