#!/bin/bash
# =============================================================================
# Semgrep Security Scanner
# =============================================================================
# Runs custom Semgrep rules against the codebase, comparing results between
# the vulnerable and remediated API versions.
#
# Usage:
#   bash scripts/semgrep-run.sh              # Run against both versions
#   bash scripts/semgrep-run.sh vulnerable   # Run against vulnerable only
#   bash scripts/semgrep-run.sh remediated   # Run against remediated only
# =============================================================================

set -euo pipefail

REPORTS_DIR="reports"
RULES_DIR="rules"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

mkdir -p "$REPORTS_DIR"

run_semgrep() {
    local target="$1"
    local label="$2"
    local output_json="$REPORTS_DIR/semgrep-${target}.json"
    local output_txt="$REPORTS_DIR/semgrep-${target}.txt"

    echo -e "${YELLOW}[*] Scanning $label...${NC}"

    # Run semgrep with custom rules
    semgrep --config="$RULES_DIR/" \
        --json \
        --output="$output_json" \
        --severity=ERROR \
        --severity=WARNING \
        "$target/" 2>/dev/null || true

    # Also output human-readable format
    semgrep --config="$RULES_DIR/" \
        --text \
        --severity=ERROR \
        --severity=WARNING \
        "$target/" > "$output_txt" 2>/dev/null || true

    # Count findings
    local count=$(python3 -c "
import json
try:
    with open('$output_json') as f:
        data = json.load(f)
    print(len(data.get('results', [])))
except:
    print('0')
" 2>/dev/null || echo "0")

    echo -e "  Found ${RED}$count${NC} issues in $label"
}

# Validate rules first
echo -e "${CYAN}[*] Validating Semgrep rules...${NC}"
semgrep --validate --config="$RULES_DIR/" 2>&1 | grep -E "(valid|invalid|error)" || true
echo ""

TARGET="${1:-both}"

if [ "$TARGET" = "vulnerable" ] || [ "$TARGET" = "both" ]; then
    run_semgrep "vulnerable" "Vulnerable API"
    echo ""
fi

if [ "$TARGET" = "remediated" ] || [ "$TARGET" = "both" ]; then
    run_semgrep "remediated" "Remediated API"
    echo ""
fi

# Summary comparison
if [ "$TARGET" = "both" ]; then
    VULN_COUNT=$(python3 -c "
import json
try:
    with open('$REPORTS_DIR/semgrep-vulnerable.json') as f:
        data = json.load(f)
    print(len(data.get('results', [])))
except:
    print('0')
" 2>/dev/null || echo "0")

    REM_COUNT=$(python3 -c "
import json
try:
    with open('$REPORTS_DIR/semgrep-remediated.json') as f:
        data = json.load(f)
    print(len(data.get('results', [])))
except:
    print('0')
" 2>/dev/null || echo "0")

    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}  Semgrep Summary${NC}"
    echo -e "${CYAN}══════════════════════════════════════════════════════════${NC}"
    echo -e "  Vulnerable API:  ${RED}$VULN_COUNT issues${NC}"
    echo -e "  Remediated API:  ${GREEN}$REM_COUNT issues${NC}"
    echo ""

    if [ "$VULN_COUNT" -gt "$REM_COUNT" ]; then
        echo -e "${GREEN}   Remediation reduced findings by $((VULN_COUNT - REM_COUNT)) issues${NC}"
    fi
fi
