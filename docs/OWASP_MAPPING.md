# OWASP Top 10 (2021) Mapping

Complete mapping of all vulnerabilities in this project to the OWASP Top 10 Web Application Security Risks.

---

## A01:2021 – Broken Access Control

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | No authentication on user/product endpoints | JWT middleware + role-based access control |
| **Example** | `GET /api/users` returns all users + passwords | Requires valid JWT; user details require admin |
| **Code** | `vulnerable/main.go:144-150` | `remediated/middleware.go:110-140` |

---

## A02:2021 – Cryptographic Failures

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | Plain text passwords, hardcoded JWT secret | bcrypt hashing, env-based secret (min 32 chars) |
| **Example** | Password `"admin123"` stored as-is | `bcrypt.GenerateFromPassword()` with cost factor |
| **Code** | `vulnerable/main.go:23,54` | `remediated/database.go:100-112` |

---

## A03:2021 – Injection

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | SQL Injection via string concatenation | Parameterized queries with `?` placeholders |
| **Example** | `fmt.Sprintf("WHERE id = %s", userID)` | `db.QueryRow("WHERE id = ?", id)` |
| **Exploit** | `GET /api/users/1 UNION SELECT * FROM users--` | No injection possible |
| **Code** | `vulnerable/main.go:210-215` | `remediated/database.go:140-148` |

---

## A04:2021 – Insecure Design

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | No input validation, `map[string]interface{}` parsing | DTO pattern with strict validation |
| **Example** | `data["username"].(string)` panics on missing field | `req.Validate()` checks all fields |
| **Code** | `vulnerable/main.go:180-190` | `remediated/dto.go:45-80` |

---

## A05:2021 – Security Misconfiguration

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | Stack trace exposure, no security headers, debug endpoint | Generic errors, full security headers, no debug |
| **Example** | `panic(fmt.Sprintf("Error: %v", err))` | `writeJSON(w, 500, NewInternalError())` |
| **Headers** | None | HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| **Code** | `vulnerable/main.go:76,280-305` | `remediated/middleware.go:190-205` |

---

## A06:2021 – Vulnerable & Outdated Components

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | No dependency checking | `govulncheck` + `trivy` in CI pipeline |
| **Example** | Older sqlite3 driver with CVEs | Regular scanning documented in Makefile |
| **Code** | `vulnerable/main.go:16` | `Makefile:52-62`, `scripts/scan.sh` |

---

## A07:2021 – Identification & Authentication Failures

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | Weak passwords accepted, JWT never expires | Strong password policy, JWT with expiration |
| **Example** | Password `"abc"` is valid | Enforces 8+ chars, upper+lower+digit |
| **JWT** | Token valid forever | Default 60 min expiration |
| **Code** | `vulnerable/main.go:245-255` | `remediated/middleware.go:50-70` |

---

## A08:2021 – Software & Data Integrity Failures

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | Weak JWT signing, "none" algorithm attack possible | HMAC-SHA256 with constant-time comparison |
| **Example** | Custom base64 "JWT" without proper signing | `crypto/hmac` + `crypto/sha256` |
| **Code** | `vulnerable/main.go:257-280` | `remediated/middleware.go:35-80` |

---

## A09:2021 – Security Logging & Monitoring Failures

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | No logging at all | Structured request logging + audit trails |
| **Example** | Silent failures | `[AUDIT] failed login attempt for: user` |
| **Code** | Missing entirely | `remediated/middleware.go:220-245` |

---

## A10:2021 – Server-Side Request Forgery (SSRF)

| Aspect | Vulnerable | Remediated |
|--------|-----------|------------|
| **Issue** | Proxy endpoint with no URL validation | Endpoint removed |
| **Example** | `GET /api/proxy?url=http://169.254.169.254/` | Not available |
| **Code** | `vulnerable/main.go:308-330` | Removed |

---

## Vulnerability Score Comparison

| Category | Vulnerable | Remediated |
|----------|-----------|------------|
| Access Control | None | JWT + RBAC |
| Cryptography | Plain text | bcrypt + HMAC |
| Injection | SQLi everywhere | Parameterized |
| Design | No validation | DTO validation |
| Configuration | Exposed info | Secure defaults |
| Components | Not tracked | Regular scanning |
| Authentication | Weak | Strong policies |
| Integrity | Weak signing | HMAC-SHA256 |
| Logging | None | Full audit |
| SSRF | Vulnerable | Removed |
