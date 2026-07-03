# DevSecOps Pipeline Integration

This document describes how to integrate this project into a DevSecOps CI/CD pipeline.

---

## Pipeline Stages

### 1. Static Application Security Testing (SAST)

**Tools:** `gosec`, `staticcheck`

```yaml
# GitHub Actions example
- name: SAST with gosec
  run: |
    gosec -fmt=sarif -out=results.sarif ./...

- name: Upload SARIF to GitHub
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

**What it catches:**
- SQL injection patterns (string concatenation in queries)
- Hardcoded credentials
- Unsafe file operations
- Insecure TLS/crypto configuration
- Race conditions

### 2. Software Composition Analysis (SCA)

**Tools:** `govulncheck`, `trivy`

```yaml
# GitHub Actions example
- name: SCA with govulncheck
  run: govulncheck ./...

- name: Trivy filesystem scan
  uses: aquasecurity/trivy-action@master
  with:
    scan-type: 'fs'
    scan-ref: '.'
    severity: 'HIGH,CRITICAL'
```

**What it catches:**
- Known CVEs in direct and transitive dependencies
- Outdated library versions
- License compliance issues

### 3. Dynamic Application Security Testing (DAST)

**Tool:** `bash scripts/scan.sh dast <url>`

```yaml
# GitHub Actions example
- name: Start API
  run: |
    make run-remediated &
    sleep 3
    bash scripts/scan.sh dast http://localhost:8081
```

**What it catches:**
- SQL injection at runtime
- Authentication bypasses
- Security header misconfigurations
- Error handling issues (stack trace exposure)
- CORS misconfigurations
- Weak password policy enforcement

### 4. Infrastructure Scanning

**Tool:** `trivy config`

```yaml
- name: IaC scanning
  run: trivy config --severity HIGH,CRITICAL .
```

**What it catches:**
- Dockerfile misconfigurations
- Kubernetes security issues
- Terraform security gaps
- Hardcoded secrets in config files

---

## Full CI/CD Pipeline Example

```yaml
name: DevSecOps Pipeline

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security:
    runs-on: ubuntu-latest

    steps:
    - uses: actions/checkout@v4

    - name: Set up Go
      uses: actions/setup-go@v5
      with:
        go-version: '1.22'

    - name: Install tools
      run: |
        go install github.com/securego/gosec/v2/cmd/gosec@latest
        go install golang.org/x/vuln/cmd/govulncheck@latest

    - name: SAST - gosec
      run: gosec -fmt=sarif -out=gosec-results.sarif ./...

    - name: SCA - govulncheck
      run: govulncheck ./...

    - name: Trivy filesystem scan
      uses: aquasecurity/trivy-action@master
      with:
        scan-type: 'fs'
        scan-ref: '.'
        severity: 'HIGH,CRITICAL'

    - name: Build
      run: |
        go build -o /dev/null ./vulnerable
        go build -o /dev/null ./remediated

    - name: Start server for DAST
      run: |
        JWT_SECRET=$(openssl rand -hex 32) \
        PORT=8081 \
        go run ./remediated &
        sleep 3

    - name: DAST tests
      run: bash scripts/test-endpoints.sh http://localhost:8081
```

---

## Local Security Pipeline

Run all security scans locally:

```bash
# Full security pipeline
bash scripts/scan.sh all

# Or individual scans
bash scripts/scan.sh sast    # Static analysis only
bash scripts/scan.sh sca     # Dependency analysis only
bash scripts/scan.sh trivy   # Filesystem scan only
bash scripts/scan.sh dast    # Dynamic testing (requires running API)

# Or via Makefile
make security-all
```

---

## Security Gates (Policies)

| Stage | Gate | Action on Failure |
|-------|------|-------------------|
| SAST | Zero critical/high issues | Block PR merge |
| SCA | Zero critical CVEs | Block PR merge |
| Trivy | Zero critical CVEs | Block PR merge |
| DAST | All security tests pass | Block PR merge |
| Build | Compiles successfully | Block PR merge |

---

## Reports

All scan results are saved to the `reports/` directory:

```
reports/
├── sast-vulnerable.json        # gosec results for vulnerable API
├── sast-vulnerable-table.txt   # Human-readable gosec output
├── sast-remediated.json        # gosec results for remediated API
├── sast-remediated-table.txt   # Human-readable gosec output
├── sca-report.txt              # govulncheck results
└── trivy-report.txt           # Trivy filesystem scan
```
