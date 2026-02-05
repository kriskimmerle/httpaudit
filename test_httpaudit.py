#!/usr/bin/env python3
"""Tests for httpaudit."""

import ast
import tempfile
import os
import sys
import json
from pathlib import Path

# Add parent to path for import
sys.path.insert(0, str(Path(__file__).parent))

from httpaudit import (
    HTTPAuditor, audit_file, audit_directory, calculate_score,
    filter_findings, Finding, CRITICAL, HIGH, MEDIUM, LOW, INFO
)


class TestHTTPAuditor:
    """Test the HTTPAuditor class."""
    
    def audit_code(self, code: str) -> HTTPAuditor:
        """Helper to audit a code string."""
        tree = ast.parse(code)
        auditor = HTTPAuditor(code, "<test>")
        auditor.visit(tree)
        auditor.finalize()
        return auditor
    
    # HA01 - Missing timeout
    def test_ha01_requests_get_no_timeout(self):
        code = '''
import requests
response = requests.get("https://api.example.com")
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) == 1
        assert "timeout" in ha01_findings[0].message.lower()
    
    def test_ha01_requests_get_with_timeout(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) == 0
    
    def test_ha01_requests_post_no_timeout(self):
        code = '''
import requests
response = requests.post("https://api.example.com", json={"key": "value"})
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) == 1
    
    def test_ha01_session_get_no_timeout(self):
        code = '''
import requests
session = requests.Session()
response = session.get("https://api.example.com")
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) >= 1
    
    def test_ha01_httpx_no_timeout(self):
        code = '''
import httpx
response = httpx.get("https://api.example.com")
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) == 1
    
    def test_ha01_urllib_no_timeout(self):
        code = '''
from urllib.request import urlopen
response = urlopen("https://api.example.com")
'''
        auditor = self.audit_code(code)
        ha01_findings = [f for f in auditor.findings if f.rule == "HA01"]
        assert len(ha01_findings) == 1
    
    # HA02 - HTTP without encryption
    def test_ha02_http_url(self):
        code = '''
import requests
response = requests.get("http://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha02_findings = [f for f in auditor.findings if f.rule == "HA02"]
        assert len(ha02_findings) == 1
        assert "HTTPS" in ha02_findings[0].suggestion
    
    def test_ha02_http_localhost_ok(self):
        code = '''
import requests
response = requests.get("http://localhost:8000", timeout=30)
'''
        auditor = self.audit_code(code)
        ha02_findings = [f for f in auditor.findings if f.rule == "HA02"]
        assert len(ha02_findings) == 0
    
    def test_ha02_http_127_ok(self):
        code = '''
import requests
response = requests.get("http://127.0.0.1:8000", timeout=30)
'''
        auditor = self.audit_code(code)
        ha02_findings = [f for f in auditor.findings if f.rule == "HA02"]
        assert len(ha02_findings) == 0
    
    def test_ha02_https_ok(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha02_findings = [f for f in auditor.findings if f.rule == "HA02"]
        assert len(ha02_findings) == 0
    
    # HA03 - SSL verification disabled
    def test_ha03_verify_false(self):
        code = '''
import requests
response = requests.get("https://api.example.com", verify=False, timeout=30)
'''
        auditor = self.audit_code(code)
        ha03_findings = [f for f in auditor.findings if f.rule == "HA03"]
        assert len(ha03_findings) == 1
        assert "SSL" in ha03_findings[0].message
    
    def test_ha03_verify_true_ok(self):
        code = '''
import requests
response = requests.get("https://api.example.com", verify=True, timeout=30)
'''
        auditor = self.audit_code(code)
        ha03_findings = [f for f in auditor.findings if f.rule == "HA03"]
        assert len(ha03_findings) == 0
    
    def test_ha03_verify_path_ok(self):
        code = '''
import requests
response = requests.get("https://api.example.com", verify="/path/to/cert.pem", timeout=30)
'''
        auditor = self.audit_code(code)
        ha03_findings = [f for f in auditor.findings if f.rule == "HA03"]
        assert len(ha03_findings) == 0
    
    # HA04 - Credentials in URL
    def test_ha04_creds_in_url(self):
        code = '''
import requests
response = requests.get("https://user:password@api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha04_findings = [f for f in auditor.findings if f.rule == "HA04"]
        assert len(ha04_findings) == 1
        assert ha04_findings[0].severity == CRITICAL
    
    def test_ha04_no_creds_ok(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha04_findings = [f for f in auditor.findings if f.rule == "HA04"]
        assert len(ha04_findings) == 0
    
    # HA05 - No error handling
    def test_ha05_no_try_except(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha05_findings = [f for f in auditor.findings if f.rule == "HA05"]
        assert len(ha05_findings) == 1
    
    def test_ha05_with_try_except(self):
        code = '''
import requests
try:
    response = requests.get("https://api.example.com", timeout=30)
except requests.RequestException:
    pass
'''
        auditor = self.audit_code(code)
        ha05_findings = [f for f in auditor.findings if f.rule == "HA05"]
        assert len(ha05_findings) == 0
    
    # HA06 - No status check
    def test_ha06_no_status_check(self):
        code = '''
import requests
def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    return response.json()
'''
        auditor = self.audit_code(code)
        ha06_findings = [f for f in auditor.findings if f.rule == "HA06"]
        assert len(ha06_findings) == 1
    
    def test_ha06_with_raise_for_status(self):
        code = '''
import requests
def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    response.raise_for_status()
    return response.json()
'''
        auditor = self.audit_code(code)
        ha06_findings = [f for f in auditor.findings if f.rule == "HA06"]
        assert len(ha06_findings) == 0
    
    def test_ha06_with_status_code_check(self):
        code = '''
import requests
def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    if response.status_code == 200:
        return response.json()
'''
        auditor = self.audit_code(code)
        ha06_findings = [f for f in auditor.findings if f.rule == "HA06"]
        assert len(ha06_findings) == 0
    
    # HA07 - Hardcoded URLs
    def test_ha07_hardcoded_url(self):
        code = '''
import requests
response = requests.get("https://api.production.example.com/v1/data", timeout=30)
'''
        auditor = self.audit_code(code)
        ha07_findings = [f for f in auditor.findings if f.rule == "HA07"]
        assert len(ha07_findings) == 1
    
    def test_ha07_localhost_ok(self):
        code = '''
import requests
response = requests.get("http://localhost:8000/api", timeout=30)
'''
        auditor = self.audit_code(code)
        ha07_findings = [f for f in auditor.findings if f.rule == "HA07"]
        assert len(ha07_findings) == 0
    
    # HA09 - Sync HTTP in async function
    def test_ha09_sync_in_async(self):
        code = '''
import requests
async def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    return response.json()
'''
        auditor = self.audit_code(code)
        ha09_findings = [f for f in auditor.findings if f.rule == "HA09"]
        assert len(ha09_findings) == 1
        assert "event loop" in ha09_findings[0].message.lower()
    
    def test_ha09_httpx_in_async_ok(self):
        code = '''
import httpx
async def fetch_data():
    async with httpx.AsyncClient() as client:
        response = await client.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha09_findings = [f for f in auditor.findings if f.rule == "HA09"]
        assert len(ha09_findings) == 0
    
    # HA11 - urllib usage
    def test_ha11_urllib(self):
        code = '''
from urllib.request import urlopen
response = urlopen("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha11_findings = [f for f in auditor.findings if f.rule == "HA11"]
        assert len(ha11_findings) == 1
    
    # HA12 - No retry logic
    def test_ha12_no_retry(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha12_findings = [f for f in auditor.findings if f.rule == "HA12"]
        assert len(ha12_findings) == 1
    
    def test_ha12_with_tenacity(self):
        code = '''
import requests
from tenacity import retry

@retry
def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    return response.json()
'''
        auditor = self.audit_code(code)
        ha12_findings = [f for f in auditor.findings if f.rule == "HA12"]
        assert len(ha12_findings) == 0
    
    def test_ha12_with_urllib3_retry(self):
        code = '''
import requests
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter

session = requests.Session()
retries = Retry(total=3, backoff_factor=0.1)
session.mount('https://', HTTPAdapter(max_retries=retries))
response = session.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        ha12_findings = [f for f in auditor.findings if f.rule == "HA12"]
        assert len(ha12_findings) == 0
    
    # Stats tracking
    def test_stats_http_calls(self):
        code = '''
import requests
requests.get("https://api.example.com", timeout=30)
requests.post("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        assert auditor.stats["http_calls"] == 2
    
    def test_stats_with_timeout(self):
        code = '''
import requests
requests.get("https://api.example.com", timeout=30)
requests.post("https://api.example.com")
'''
        auditor = self.audit_code(code)
        assert auditor.stats["with_timeout"] == 1


class TestAuditFile:
    """Test the audit_file function."""
    
    def test_audit_valid_file(self):
        code = '''
import requests
response = requests.get("https://api.example.com", timeout=30)
'''
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            result = audit_file(f.name)
            
            assert result.path == f.name
            assert isinstance(result.findings, list)
            
            os.unlink(f.name)
    
    def test_audit_nonexistent_file(self):
        result = audit_file("/nonexistent/path/file.py")
        assert len(result.findings) == 1
        assert result.findings[0].rule == "ERR"
    
    def test_audit_syntax_error(self):
        code = '''
import requests
def broken(
'''
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            result = audit_file(f.name)
            
            assert len(result.findings) == 1
            assert result.findings[0].rule == "ERR"
            assert "syntax" in result.findings[0].message.lower()
            
            os.unlink(f.name)


class TestAuditDirectory:
    """Test the audit_directory function."""
    
    def test_audit_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create test files
            file1 = os.path.join(tmpdir, "client.py")
            file2 = os.path.join(tmpdir, "api.py")
            
            with open(file1, 'w') as f:
                f.write('import requests\nrequests.get("https://api.com", timeout=30)')
            with open(file2, 'w') as f:
                f.write('import httpx\nhttpx.get("https://api.com")')
            
            results = audit_directory(tmpdir)
            
            assert len(results) == 2
    
    def test_audit_directory_excludes_venv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create venv directory
            venv_dir = os.path.join(tmpdir, ".venv")
            os.makedirs(venv_dir)
            
            # File in main dir
            file1 = os.path.join(tmpdir, "main.py")
            with open(file1, 'w') as f:
                f.write('import requests')
            
            # File in venv (should be excluded)
            file2 = os.path.join(venv_dir, "ignored.py")
            with open(file2, 'w') as f:
                f.write('import requests')
            
            results = audit_directory(tmpdir)
            
            assert len(results) == 1
            assert "main.py" in results[0].path


class TestCalculateScore:
    """Test score calculation."""
    
    def test_perfect_score(self):
        score, grade = calculate_score([])
        assert score == 100
        assert grade == "A+"
    
    def test_critical_deduction(self):
        findings = [Finding(
            rule="HA04", message="test", severity=CRITICAL,
            line=1, column=0
        )]
        score, grade = calculate_score(findings)
        assert score == 75
        assert grade == "B"
    
    def test_high_deduction(self):
        findings = [Finding(
            rule="HA01", message="test", severity=HIGH,
            line=1, column=0
        )]
        score, grade = calculate_score(findings)
        assert score == 85
        assert grade == "A-"
    
    def test_multiple_findings(self):
        findings = [
            Finding(rule="HA01", message="test", severity=HIGH, line=1, column=0),
            Finding(rule="HA02", message="test", severity=MEDIUM, line=2, column=0),
            Finding(rule="HA07", message="test", severity=LOW, line=3, column=0),
        ]
        score, grade = calculate_score(findings)
        # 100 - 15 - 8 - 3 = 74
        assert score == 74
        assert grade == "B-"
    
    def test_floor_at_zero(self):
        findings = [Finding(
            rule="HA04", message="test", severity=CRITICAL,
            line=1, column=0
        ) for _ in range(10)]
        score, grade = calculate_score(findings)
        assert score == 0
        assert grade == "F"


class TestFilterFindings:
    """Test finding filtering."""
    
    def test_filter_critical(self):
        findings = [
            Finding(rule="R1", message="", severity=CRITICAL, line=1, column=0),
            Finding(rule="R2", message="", severity=HIGH, line=2, column=0),
            Finding(rule="R3", message="", severity=MEDIUM, line=3, column=0),
        ]
        filtered = filter_findings(findings, CRITICAL)
        assert len(filtered) == 1
        assert filtered[0].rule == "R1"
    
    def test_filter_high(self):
        findings = [
            Finding(rule="R1", message="", severity=CRITICAL, line=1, column=0),
            Finding(rule="R2", message="", severity=HIGH, line=2, column=0),
            Finding(rule="R3", message="", severity=MEDIUM, line=3, column=0),
        ]
        filtered = filter_findings(findings, HIGH)
        assert len(filtered) == 2
    
    def test_filter_info_includes_all(self):
        findings = [
            Finding(rule="R1", message="", severity=CRITICAL, line=1, column=0),
            Finding(rule="R2", message="", severity=INFO, line=2, column=0),
        ]
        filtered = filter_findings(findings, INFO)
        assert len(filtered) == 2


class TestEdgeCases:
    """Test edge cases and complex patterns."""
    
    def audit_code(self, code: str) -> HTTPAuditor:
        tree = ast.parse(code)
        auditor = HTTPAuditor(code, "<test>")
        auditor.visit(tree)
        auditor.finalize()
        return auditor
    
    def test_aliased_import(self):
        code = '''
import requests as req
req.get("https://api.example.com")
'''
        auditor = self.audit_code(code)
        assert auditor.stats["http_calls"] == 1
    
    def test_from_import_session(self):
        code = '''
from requests import Session
with Session() as s:
    s.get("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        assert auditor.stats["http_calls"] == 1
    
    def test_nested_try(self):
        code = '''
import requests
try:
    try:
        response = requests.get("https://api.example.com", timeout=30)
    except ValueError:
        pass
except requests.RequestException:
    pass
'''
        auditor = self.audit_code(code)
        ha05_findings = [f for f in auditor.findings if f.rule == "HA05"]
        assert len(ha05_findings) == 0
    
    def test_multiple_methods(self):
        code = '''
import requests
requests.get("https://api.example.com", timeout=30)
requests.post("https://api.example.com", timeout=30)
requests.put("https://api.example.com", timeout=30)
requests.delete("https://api.example.com", timeout=30)
requests.patch("https://api.example.com", timeout=30)
'''
        auditor = self.audit_code(code)
        assert auditor.stats["http_calls"] == 5
    
    def test_class_method_http_call(self):
        code = '''
import requests

class APIClient:
    def fetch(self):
        response = requests.get("https://api.example.com", timeout=30)
        response.raise_for_status()
        return response.json()
'''
        auditor = self.audit_code(code)
        assert auditor.stats["http_calls"] == 1
        ha06_findings = [f for f in auditor.findings if f.rule == "HA06"]
        assert len(ha06_findings) == 0
    
    def test_empty_file(self):
        code = ''
        auditor = self.audit_code(code)
        assert len(auditor.findings) == 0
        assert auditor.stats["http_calls"] == 0
    
    def test_no_http_code(self):
        code = '''
def add(a, b):
    return a + b

result = add(1, 2)
'''
        auditor = self.audit_code(code)
        assert len(auditor.findings) == 0
        assert auditor.stats["http_calls"] == 0


class TestGoodPatterns:
    """Test that good patterns don't produce findings."""
    
    def audit_code(self, code: str) -> HTTPAuditor:
        tree = ast.parse(code)
        auditor = HTTPAuditor(code, "<test>")
        auditor.visit(tree)
        auditor.finalize()
        return auditor
    
    def test_well_written_client(self):
        code = '''
import requests
from tenacity import retry, stop_after_attempt, wait_exponential

@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1))
def fetch_data(url: str) -> dict:
    """Fetch data from API with retry logic."""
    try:
        response = requests.get(
            url,
            timeout=30,
            headers={"User-Agent": "MyApp/1.0"}
        )
        response.raise_for_status()
        return response.json()
    except requests.RequestException as e:
        raise RuntimeError(f"Failed to fetch {url}: {e}")
'''
        auditor = self.audit_code(code)
        
        # Should have no critical/high findings
        critical_high = [f for f in auditor.findings 
                        if f.severity in (CRITICAL, HIGH)]
        assert len(critical_high) == 0


def run_tests():
    """Run all tests and report results."""
    import traceback
    
    test_classes = [
        TestHTTPAuditor,
        TestAuditFile,
        TestAuditDirectory,
        TestCalculateScore,
        TestFilterFindings,
        TestEdgeCases,
        TestGoodPatterns,
    ]
    
    total_tests = 0
    passed_tests = 0
    failed_tests = []
    
    for test_class in test_classes:
        instance = test_class()
        test_methods = [m for m in dir(instance) if m.startswith('test_')]
        
        for method_name in test_methods:
            total_tests += 1
            method = getattr(instance, method_name)
            
            try:
                method()
                passed_tests += 1
                print(f"  ✓ {test_class.__name__}.{method_name}")
            except AssertionError as e:
                failed_tests.append((f"{test_class.__name__}.{method_name}", str(e)))
                print(f"  ✗ {test_class.__name__}.{method_name}: {e}")
            except Exception as e:
                failed_tests.append((f"{test_class.__name__}.{method_name}", traceback.format_exc()))
                print(f"  ✗ {test_class.__name__}.{method_name}: {e}")
    
    print(f"\n{'='*60}")
    print(f"Results: {passed_tests}/{total_tests} tests passed")
    
    if failed_tests:
        print(f"\nFailed tests:")
        for name, error in failed_tests:
            print(f"  - {name}")
            if error:
                print(f"    {error[:200]}")
    
    return len(failed_tests) == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
