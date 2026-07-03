# DevSecOps Playground

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat&logo=go)](https://golang.org/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%202021-red)](https://owasp.org/www-project-top-ten/)
[![SAST](https://img.shields.io/badge/SAST-gosec-green)](https://github.com/securego/gosec)
[![SCA](https://img.shields.io/badge/SCA-govulncheck-blue)](https://golang.org/x/vuln)
[![License](https://img.shields.io/badge/license-MIT-brightgreen)](LICENSE)
[![GitHub Actions](https://img.shields.io/badge/CI-DevSecOps%20Pipeline-2088FF?style=flat&logo=githubactions&logoColor=white)](.github/workflows/devsecops.yml)
[![Last Commit](https://img.shields.io/github/last-commit/andriel300/DevSecOps-Playground)](https://github.com/andriel300/DevSecOps-Playground/commits/main)
[![Repo Size](https://img.shields.io/github/repo-size/andriel300/DevSecOps-Playground)](https://github.com/andriel300/DevSecOps-Playground)
[![Go Report Card](https://goreportcard.com/badge/github.com/andriel300/DevSecOps-Playground)](https://goreportcard.com/report/github.com/andriel300/DevSecOps-Playground)
[![CodeQL](https://img.shields.io/badge/CodeQL-ready-blueviolet?style=flat&logo=github)](https://github.com/andriel300/DevSecOps-Playground/security)
[![Semgrep](https://img.shields.io/badge/Semgrep-24%20custom%20rules-1976D2?style=flat&logo=semgrep)](rules/)

**A hands-on DevSecOps demonstration project in Go**  
*Intentionally vulnerable API -> Security analysis -> Remediation -> CI/CD Pipeline*

</div>

---

## Overview

This project demonstrates the complete DevSecOps lifecycle:

1. **Vulnerable API** — A Go REST API with 10 intentional OWASP Top 10 vulnerabilities
2. **Security Scanning** — Automated SAST, SCA, and DAST analysis
3. **Remediated API** — The same API with all vulnerabilities fixed

Perfect for:
- **Portfolio** — Showcase DevSecOps expertise to recruiters
- **Learning** — Understand OWASP Top 10 in real code
- **Training** — Security awareness for development teams
- **Interview prep** — Demonstrate security knowledge in action

---

## Project Structure

```
DevSecOps-Playground/
│
├── vulnerable/              # Vulnerable version (intentionally insecure)
│   └── main.go             # Single-file API with ALL vulnerabilities
│
├── remediated/              # Remediated version (properly secured)
│   ├── main.go             # Entry point with graceful shutdown
│   ├── config.go           # Environment-based configuration
│   ├── database.go         # Parameterized database queries
│   ├── handlers.go         # HTTP handlers with validation
│   ├── middleware.go       # Auth, CORS, logging, rate limiting
│   ├── models.go           # Safe data models (no password exposure)
│   └── dto.go              # Input DTOs with strict validation
│
├── scripts/                 # Security and testing scripts
│   ├── scan.sh             # SAST + SCA + Trivy scanner
│   ├── test-endpoints.sh   # Automated API endpoint tests
│   └── setup.sh            # Environment setup
│
├── docs/                    # Documentation
│   ├── VULNERABILITIES.md  # Detailed vulnerability reference
│   ├── OWASP_MAPPING.md    # OWASP Top 10 mapping
│   └── DEVSECOPS_PIPELINE.md # CI/CD integration guide
│
├── Makefile                 # Build automation
├── .env.example             # Environment template
└── README.md                # You are here
```

---

## Quick Start

### Prerequisites

- Go 1.22+
- Make (optional)

### Setup

```bash
# Clone and enter the project
git clone <repo-url>
cd DevSecOps-Playground

# Run setup (installs deps & security tools)
bash scripts/setup.sh

# Or simply
make setup
```

### Run the Vulnerable API

```bash
# Terminal 1: Start the vulnerable API
make run-vulnerable

# The vulnerable API will start on http://localhost:8080
```

### Run the Remediated API

```bash
# Terminal 1: Start the remediated API
make run-remediated

# The remediated API will start on http://localhost:8081
```

---

## Security Scanning Pipeline

Run the full security pipeline:

```bash
# Run all security scans
make security-all
```

### What it does:

| Scan | Tool | Purpose |
|------|------|---------|
| **SAST** | gosec | Finds insecure code patterns (SQLi, hardcoded secrets, etc.) |
| **SCA** | govulncheck | Checks dependencies for known CVEs |
| **Filesystem** | trivy | Comprehensive filesystem vulnerability scan |

### Example output:

```
══════════════════════════════════════════════════════════
  SAST - Static Application Security Testing
  Tool: gosec
══════════════════════════════════════════════════════════

[*] Running gosec on vulnerable/...
[OK] gosec scan complete for vulnerable/

[*] Running gosec on remediated/...
[OK] gosec scan complete for remediated/

[*] Vulnerability Count Summary (gosec):
  Vulnerable API:  8 issues
  Remediated API:  0 issues
```

---

## API Endpoints Comparison

| Endpoint | Vulnerable | Remediated |
|----------|-----------|------------|
| `GET /api/health` | OK | OK + timestamp |
| `POST /api/register` | Plain text password | bcrypt hashing + validation |
| `POST /api/login` | SQLi + plain text | Parameterized + bcrypt |
| `GET /api/users` | No auth required | JWT required |
| `GET /api/users/{id}` | SQL Injection | Parameterized + admin only |
| `GET /api/products` | SQLi in category filter | Parameterized |
| `GET /api/products/{id}` | SQL Injection | Parameterized |
| `GET /api/search` | SQL Injection | Parameterized + validation |
| `POST /api/products` | No validation + no auth | Admin only + DTO validation |
| `GET /api/users/me` | Not available | JWT required |
| `GET /api/debug` | Leaks secrets + env | Removed |
| `GET /api/proxy` | SSRF vulnerability | Removed |

---

## Vulnerability Scorecard

| OWASP Category | Vulnerable | Remediated |
|---------------|-----------|------------|
| **A01** Broken Access Control | No auth checks | JWT + RBAC |
| **A02** Cryptographic Failures | Plain text, hardcoded secret | bcrypt, env-based secret |
| **A03** Injection | SQL Injection everywhere | Parameterized queries |
| **A04** Insecure Design | No input validation | DTO validation |
| **A05** Security Misconfiguration | Stack traces, debug endpoint | Secure headers, generic errors |
| **A06** Vulnerable Components | No dependency scanning | govulncheck + trivy |
| **A07** Auth Failures | Weak passwords, eternal JWT | Strong policies, JWT expiry |
| **A08** Integrity Failures | Weak JWT signing | HMAC-SHA256 |
| **A09** Logging Failures | No logging | Full audit trail |
| **A10** SSRF | Unrestricted proxy | Removed |

---

## Security Tools Demonstrated

| Tool | Category | Purpose |
|------|----------|---------|
| [gosec](https://github.com/securego/gosec) | SAST | Go-specific security analysis |
| [govulncheck](https://golang.org/x/vuln) | SCA | Go vulnerability database |
| [Trivy](https://github.com/aquasecurity/trivy) | SCA | Comprehensive vulnerability scanner |
| [staticcheck](https://staticcheck.io/) | Linter | Go static analysis (optional) |
| [OWASP ZAP](https://www.zaproxy.org/) | DAST | Dynamic testing (CI integration) |

---

## Further Reading

- [OWASP Top 10 2021](https://owasp.org/www-project-top-ten/) — Official documentation
- [OWASP Go Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Go_Security_Cheat_Sheet.html)
- [Go Security Policy](https://go.dev/security/) — Official Go security practices
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)

---

## Contributing

Found a vulnerability not covered? Want to add another security tool? PRs welcome!

---

## Disclaimer

**The `vulnerable/` API contains intentional security flaws.** Never use it in production or expose it to the internet. It is for educational purposes only.
