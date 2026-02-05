# httpaudit

**HTTP Client Code Auditor** — static analysis for Python HTTP client code. Detects missing timeouts, error handling, SSL issues, and more. Zero dependencies.

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)]()

## Why?

Every Python app makes HTTP calls, and most do it wrong:

- **Missing timeouts** → Your app hangs forever waiting for a dead server
- **No error handling** → Network blips crash your entire process
- **No retry logic** → Transient failures become permanent failures
- **verify=False** → MITM attacks work perfectly
- **Credentials in URLs** → Secrets end up in logs everywhere

Existing linters check code style and types. **httpaudit** checks whether your HTTP client code will actually survive production.

## Installation

```bash
# Copy the single file
curl -O https://raw.githubusercontent.com/kriskimmerle/httpaudit/main/httpaudit.py
chmod +x httpaudit.py

# Or clone the repo
git clone https://github.com/kriskimmerle/httpaudit.git
```

## Usage

```bash
# Audit a file
python httpaudit.py api_client.py

# Audit a directory
python httpaudit.py src/

# CI mode (exit 1 if score < threshold)
python httpaudit.py --check --min-score 80 .

# JSON output
python httpaudit.py --json api/

# Verbose with suggestions
python httpaudit.py -v myapp/

# Filter by severity
python httpaudit.py --min-severity high .

# Ignore specific rules
python httpaudit.py --ignore HA07 --ignore HA10 .
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| HA01 | HIGH | Missing timeout parameter (infinite wait by default) |
| HA02 | MEDIUM | HTTP URL without encryption |
| HA03 | HIGH | SSL verification disabled (verify=False) |
| HA04 | CRITICAL | Credentials embedded in URL |
| HA05 | MEDIUM | No error handling (not in try/except) |
| HA06 | MEDIUM | No response status check |
| HA07 | LOW | Hardcoded URLs |
| HA08 | INFO | Session not in context manager |
| HA09 | HIGH | Synchronous HTTP in async function |
| HA10 | INFO | Missing User-Agent header |
| HA11 | LOW | Using urllib (prefer requests/httpx) |
| HA12 | LOW | No retry logic detected |

## Examples

### Bad Code (Grade: F)

```python
import requests

def get_user(user_id):
    # HA01: No timeout
    # HA05: No try/except
    # HA06: No status check
    # HA07: Hardcoded URL
    response = requests.get(f"http://api.example.com/users/{user_id}")  # HA02: HTTP
    return response.json()
```

### Good Code (Grade: A)

```python
import requests
from tenacity import retry, stop_after_attempt
from myapp.config import API_BASE_URL

@retry(stop=stop_after_attempt(3))
def get_user(user_id: int) -> dict:
    """Fetch user data from API."""
    try:
        response = requests.get(
            f"{API_BASE_URL}/users/{user_id}",
            timeout=30,
            headers={"User-Agent": "MyApp/1.0"}
        )
        response.raise_for_status()
        return response.json()
    except requests.RequestException as e:
        logger.error(f"Failed to fetch user {user_id}: {e}")
        raise
```

## Output

```
📁 api/client.py
  🔴 [HA04] L15: Credentials embedded in URL (user:pass@host pattern)
  🟠 [HA01] L23: HTTP call without timeout parameter
  🟠 [HA03] L31: SSL certificate verification disabled (verify=False)
  🟡 [HA05] L23: HTTP call without error handling
  🟡 [HA06] L23: HTTP response status not checked

============================================================
📊 Summary: 3 files, 5 findings
   HTTP calls: 8
   With timeout: 5 (62%)
   With error handling: 4 (50%)

⚠️ Grade: D (52/100)
```

## JSON Output

```json
{
  "version": "1.0.0",
  "score": 52,
  "grade": "D",
  "summary": {
    "files": 3,
    "total_findings": 5,
    "by_severity": {
      "critical": 1,
      "high": 2,
      "medium": 2,
      "low": 0,
      "info": 0
    }
  },
  "results": [...]
}
```

## Supported Libraries

- **requests** — `requests.get()`, `requests.Session()`, etc.
- **httpx** — `httpx.get()`, `httpx.Client()`, `httpx.AsyncClient()`
- **urllib** — `urllib.request.urlopen()`, `urllib.request.Request()`
- **aiohttp** — Basic detection

## CI Integration

### GitHub Actions

```yaml
- name: HTTP Audit
  run: |
    python httpaudit.py --check --min-score 80 src/
```

### Pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: httpaudit
        name: HTTP Client Audit
        entry: python httpaudit.py --check
        language: python
        types: [python]
```

## Scoring

- **CRITICAL**: -25 points (credentials in URL)
- **HIGH**: -15 points (no timeout, verify=False, sync-in-async)
- **MEDIUM**: -8 points (no error handling, no status check, HTTP URLs)
- **LOW**: -3 points (hardcoded URLs, urllib, no retry)
- **INFO**: -1 point (no headers, session cleanup)

Grades: A+ (95+), A (90+), B (75+), C (60+), D (50+), F (<50)

## Why Zero Dependencies?

1. **No supply chain risk** — You can audit httpaudit.py in 5 minutes
2. **No installation issues** — Just copy the file
3. **Works everywhere** — Python 3.9+ stdlib only
4. **Fast** — No heavy frameworks, just AST parsing

## Related Tools

- **bandit** — General Python security linter (doesn't know HTTP semantics)
- **safety** — Checks for vulnerable dependencies (not code patterns)
- **requests-toolbelt** — Helpers for requests (not a linter)

httpaudit fills the gap: it understands HTTP client patterns and their real-world failure modes.

## License

MIT
