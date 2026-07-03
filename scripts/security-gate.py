#!/usr/bin/env python3
"""
Security Gate Script for DevSecOps Playground CI pipeline.

Checks scan results and exits with code 1 if any HIGH/CRITICAL issues found.
Called by .github/workflows/devsecops.yml

Usage:
    python3 scripts/security-gate.py               # Check all reports
    python3 scripts/security-gate.py reports/       # Scan from specific dir
"""

import json
import os
import sys

REPORTS_DIR = sys.argv[1] if len(sys.argv) > 1 else "reports"


def check_gosec():
    """Check gosec JSON output for HIGH/CRITICAL issues."""
    path = os.path.join(REPORTS_DIR, "sast-remediated.json")
    if not os.path.exists(path):
        print("  [SKIP] sast-remediated.json not found")
        return True

    with open(path) as f:
        data = json.load(f)

    issues = [
        i for i in data.get("Issues", [])
        if i.get("severity", "").upper() in ("HIGH", "CRITICAL")
    ]

    if issues:
        print(f"  [FAIL] gosec found {len(issues)} HIGH/CRITICAL issue(s):")
        for i in issues:
            print(f"         [{i['severity']}] {i['details']} ({i['file']}:{i['line']})")
        return False

    print("  [PASS] gosec: no HIGH/CRITICAL issues in remediated code")
    return True


def check_govulncheck():
    """Check govulncheck output for vulnerable dependencies.

    Look for actual vulnerability IDs (GO- or CVE- patterns) rather than
    scanning for the word "vulnerability" alone, which can match
    harmless text like "No vulnerabilities found."
    """
    path = os.path.join(REPORTS_DIR, "sca-report.txt")
    if not os.path.exists(path):
        print("  [SKIP] sca-report.txt not found")
        return True

    with open(path) as f:
        content = f.read()

    found_issues = False
    for line in content.splitlines():
        if "GO-" in line or "CVE-" in line:
            print(f"  [FAIL] Found vulnerable dependency: {line.strip()}")
            found_issues = True

    if found_issues:
        return False

    print("  [PASS] govulncheck: no vulnerable dependencies found")
    return True


def check_trivy():
    """Check Trivy output for HIGH/CRITICAL issues."""
    path = os.path.join(REPORTS_DIR, "trivy-report.txt")
    if not os.path.exists(path):
        print("  [SKIP] trivy-report.txt not found")
        return True

    with open(path) as f:
        content = f.read()

    if "CRITICAL" in content or "HIGH" in content:
        print("  [FAIL] Trivy found HIGH/CRITICAL filesystem issues")
        return False

    print("  [PASS] Trivy: no HIGH/CRITICAL filesystem issues")
    return True


def main():
    print("Running Security Gate...")
    print(f"  Reports directory: {REPORTS_DIR}")
    print()

    checks = [
        ("SAST (gosec)", check_gosec),
        ("SCA (govulncheck)", check_govulncheck),
        ("Filesystem (Trivy)", check_trivy),
    ]

    failures = 0
    for name, check_fn in checks:
        print(f"[*] {name}...")
        if not check_fn():
            failures += 1
        print()

    if failures > 0:
        print(f"SECURITY GATE FAILED: {failures} check(s) failed")
        sys.exit(1)

    print("SECURITY GATE PASSED: all checks passed")
    sys.exit(0)


if __name__ == "__main__":
    main()
