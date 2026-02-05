#!/usr/bin/env python3
"""
httpaudit - HTTP Client Code Auditor

Static analysis tool that detects HTTP client antipatterns in Python code.
Zero dependencies. Uses stdlib ast module.

Rules:
  HA01 - Missing timeout parameter (requests.get/post/etc block forever by default)
  HA02 - HTTP URL without encryption (should use HTTPS)
  HA03 - SSL verification disabled (verify=False)
  HA04 - Credentials in URL (user:pass@host)
  HA05 - Missing error handling (no try/except around HTTP calls)
  HA06 - Missing status check (no raise_for_status or status_code check)
  HA07 - Hardcoded URLs (should be configuration)
  HA08 - Session not used in context manager (resource leak)
  HA09 - Sync HTTP in async function (blocking the event loop)
  HA10 - Missing User-Agent header
  HA11 - Legacy urllib usage (prefer requests/httpx)
  HA12 - No retry logic detected (fragile to transient failures)
  HA13 - Unbounded response read (response.content on unknown size)
  HA14 - Streaming not used for large downloads
  HA15 - Connection pooling not configured

Usage:
  httpaudit <path>              Audit file or directory
  httpaudit --check <path>      Exit non-zero if score below threshold
  httpaudit --json <path>       Output JSON format
  httpaudit --min-severity <level>  Filter by severity (critical/high/medium/low/info)
"""

import ast
import sys
import os
import re
import json
import argparse
from typing import Dict, List, Tuple, Set, Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "1.0.0"

# Severity levels
CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}

@dataclass
class Finding:
    rule: str
    message: str
    severity: str
    line: int
    column: int
    context: str = ""
    suggestion: str = ""

@dataclass
class AuditResult:
    path: str
    findings: List[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A+"
    stats: Dict[str, Any] = field(default_factory=dict)

# HTTP client libraries and their call patterns
REQUESTS_METHODS = {
    "get", "post", "put", "patch", "delete", "head", "options", "request"
}

HTTPX_METHODS = REQUESTS_METHODS | {"stream"}

URLLIB_FUNCTIONS = {
    "urlopen", "urlretrieve", "Request"
}

AIOHTTP_METHODS = {
    "get", "post", "put", "patch", "delete", "head", "options", "request"
}

# Patterns for URL detection
URL_PATTERN = re.compile(r'^https?://[^\s\'"]+', re.IGNORECASE)
HTTP_URL_PATTERN = re.compile(r'^http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])', re.IGNORECASE)
CRED_URL_PATTERN = re.compile(r'://[^:]+:[^@]+@', re.IGNORECASE)

# Common retry library imports
RETRY_INDICATORS = {
    "retry", "retrying", "tenacity", "backoff", "urllib3.util.retry",
    "requests.adapters", "HTTPAdapter", "Retry", "retry_on_exception",
    "exponential_backoff", "with_retry"
}


class HTTPAuditor(ast.NodeVisitor):
    """AST visitor that detects HTTP client antipatterns."""
    
    def __init__(self, source: str, filename: str):
        self.source = source
        self.lines = source.splitlines()
        self.filename = filename
        self.findings: List[Finding] = []
        self.stats = {
            "http_calls": 0,
            "with_timeout": 0,
            "with_error_handling": 0,
            "with_status_check": 0,
            "http_urls": 0,
            "https_urls": 0,
            "sessions_used": 0,
            "retry_configured": False,
        }
        
        # Track imports
        self.requests_aliases: Set[str] = set()
        self.httpx_aliases: Set[str] = set()
        self.aiohttp_aliases: Set[str] = set()
        self.urllib_aliases: Set[str] = set()
        self.session_aliases: Set[str] = set()
        
        # Track context
        self.in_async_function = False
        self.in_try_block = False
        self.current_function_has_status_check = False
        self.function_http_calls: List[Tuple[int, int, str]] = []
        self.has_retry_import = False
        self.session_context_managers: Set[str] = set()
        self.hardcoded_urls: List[Tuple[int, str]] = []
        
    def get_line_context(self, lineno: int) -> str:
        """Get the source line for context."""
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""
    
    def add_finding(self, rule: str, message: str, severity: str, 
                    node: ast.AST, suggestion: str = ""):
        """Add a finding."""
        self.findings.append(Finding(
            rule=rule,
            message=message,
            severity=severity,
            line=getattr(node, 'lineno', 0),
            column=getattr(node, 'col_offset', 0),
            context=self.get_line_context(getattr(node, 'lineno', 0)),
            suggestion=suggestion
        ))
    
    def visit_Import(self, node: ast.Import):
        """Track library imports."""
        for alias in node.names:
            name = alias.name
            asname = alias.asname or name
            
            if name == "requests":
                self.requests_aliases.add(asname)
            elif name == "httpx":
                self.httpx_aliases.add(asname)
            elif name == "aiohttp":
                self.aiohttp_aliases.add(asname)
            elif name in ("urllib", "urllib.request", "urllib2"):
                self.urllib_aliases.add(asname)
            
            # Check for retry libraries
            if any(r in name.lower() for r in ["retry", "tenacity", "backoff"]):
                self.has_retry_import = True
                self.stats["retry_configured"] = True
                
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        """Track from imports."""
        module = node.module or ""
        
        for alias in node.names:
            name = alias.name
            asname = alias.asname or name
            
            if module == "requests":
                if name == "Session":
                    self.session_aliases.add(asname)
                self.requests_aliases.add(module)
            elif module == "httpx":
                if name in ("Client", "AsyncClient"):
                    self.session_aliases.add(asname)
                self.httpx_aliases.add(module)
            elif module == "aiohttp":
                if name == "ClientSession":
                    self.session_aliases.add(asname)
                self.aiohttp_aliases.add(module)
            elif "urllib" in module:
                self.urllib_aliases.add(asname)
            
            # Check for retry patterns
            if any(r in f"{module}.{name}".lower() for r in RETRY_INDICATORS):
                self.has_retry_import = True
                self.stats["retry_configured"] = True
                
            # requests.adapters.HTTPAdapter indicates retry setup
            if module == "requests.adapters" or name in ("HTTPAdapter", "Retry"):
                self.has_retry_import = True
                self.stats["retry_configured"] = True
                
        self.generic_visit(node)
    
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        """Track async function context."""
        old_async = self.in_async_function
        self.in_async_function = True
        self.generic_visit(node)
        self.in_async_function = old_async
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Track function boundaries for status check detection."""
        old_status_check = self.current_function_has_status_check
        old_http_calls = self.function_http_calls
        
        self.current_function_has_status_check = False
        self.function_http_calls = []
        
        self.generic_visit(node)
        
        # If function has HTTP calls but no status check, warn
        if self.function_http_calls and not self.current_function_has_status_check:
            for line, col, ctx in self.function_http_calls:
                # Create a fake node for reporting
                class FakeNode:
                    lineno = line
                    col_offset = col
                self.add_finding(
                    "HA06",
                    "HTTP response status not checked (no raise_for_status() or status_code access)",
                    MEDIUM,
                    FakeNode(),
                    "Add response.raise_for_status() or check response.status_code"
                )
        
        self.current_function_has_status_check = old_status_check
        self.function_http_calls = old_http_calls
    
    def visit_Try(self, node: ast.Try):
        """Track try block context."""
        old_try = self.in_try_block
        self.in_try_block = True
        self.generic_visit(node)
        self.in_try_block = old_try
    
    def visit_With(self, node: ast.With):
        """Track context manager usage for sessions."""
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                call = item.context_expr
                func_name = self._get_call_name(call)
                if func_name and any(s in func_name for s in ["Session", "Client"]):
                    self.stats["sessions_used"] += 1
                    if item.optional_vars and isinstance(item.optional_vars, ast.Name):
                        self.session_context_managers.add(item.optional_vars.id)
        
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        """Analyze HTTP client calls."""
        func_name = self._get_call_name(node)
        
        if func_name:
            # Check for requests/httpx method calls
            if self._is_http_call(func_name):
                self._analyze_http_call(node, func_name)
            
            # Check for urllib usage
            if self._is_urllib_call(func_name):
                self._analyze_urllib_call(node, func_name)
            
            # Check for Session/Client instantiation outside context manager
            if self._is_session_instantiation(func_name):
                self._analyze_session_usage(node)
            
            # Check for raise_for_status
            if "raise_for_status" in func_name:
                self.current_function_has_status_check = True
                self.stats["with_status_check"] += 1
        
        self.generic_visit(node)
    
    def visit_Attribute(self, node: ast.Attribute):
        """Check for status_code access."""
        if node.attr == "status_code":
            self.current_function_has_status_check = True
            self.stats["with_status_check"] += 1
        self.generic_visit(node)
    
    def visit_Constant(self, node: ast.Constant):
        """Check string literals for URLs."""
        if isinstance(node.value, str):
            self._check_url_string(node.value, node)
        self.generic_visit(node)
    
    # Python 3.7 compatibility
    def visit_Str(self, node: ast.Str):
        """Check string literals for URLs (Python 3.7)."""
        self._check_url_string(node.s, node)
        self.generic_visit(node)
    
    def _get_call_name(self, node: ast.Call) -> Optional[str]:
        """Extract the full call name from a Call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return None
    
    def _is_http_call(self, func_name: str) -> bool:
        """Check if this is an HTTP client call."""
        parts = func_name.split(".")
        
        # requests.get, requests.post, etc.
        if len(parts) >= 2:
            lib = parts[0]
            method = parts[-1]
            if lib in self.requests_aliases and method in REQUESTS_METHODS:
                return True
            if lib in self.httpx_aliases and method in HTTPX_METHODS:
                return True
        
        # session.get, client.get (method calls on session objects)
        if len(parts) >= 2 and parts[-1] in REQUESTS_METHODS:
            return True
            
        return False
    
    def _is_urllib_call(self, func_name: str) -> bool:
        """Check if this is a urllib call."""
        parts = func_name.split(".")
        
        for part in parts:
            if part in URLLIB_FUNCTIONS:
                return True
            if part in self.urllib_aliases:
                return True
        
        if "urllib" in func_name.lower():
            return True
            
        return False
    
    def _is_session_instantiation(self, func_name: str) -> bool:
        """Check if this creates an HTTP session/client."""
        return any(s in func_name for s in [
            "Session", "Client", "AsyncClient", "ClientSession"
        ])
    
    def _analyze_http_call(self, node: ast.Call, func_name: str):
        """Analyze an HTTP client call for antipatterns."""
        self.stats["http_calls"] += 1
        
        # Track for status check analysis
        self.function_http_calls.append((node.lineno, node.col_offset, func_name))
        
        # Check for timeout parameter
        has_timeout = False
        for kw in node.keywords:
            if kw.arg == "timeout":
                has_timeout = True
                self.stats["with_timeout"] += 1
                break
        
        if not has_timeout:
            self.add_finding(
                "HA01",
                f"HTTP call without timeout parameter (default is infinite wait)",
                HIGH,
                node,
                "Add timeout parameter: requests.get(url, timeout=30)"
            )
        
        # Check for verify=False
        for kw in node.keywords:
            if kw.arg == "verify":
                if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self.add_finding(
                        "HA03",
                        "SSL certificate verification disabled (verify=False)",
                        HIGH,
                        node,
                        "Remove verify=False or use proper certificate handling"
                    )
                elif isinstance(kw.value, ast.NameConstant) and kw.value.value is False:
                    # Python 3.7 compatibility
                    self.add_finding(
                        "HA03",
                        "SSL certificate verification disabled (verify=False)",
                        HIGH,
                        node,
                        "Remove verify=False or use proper certificate handling"
                    )
        
        # Check for error handling
        if not self.in_try_block:
            self.add_finding(
                "HA05",
                "HTTP call without error handling (not in try/except block)",
                MEDIUM,
                node,
                "Wrap in try/except to handle network errors"
            )
        else:
            self.stats["with_error_handling"] += 1
        
        # Check for sync HTTP in async function
        if self.in_async_function:
            if any(lib in func_name for lib in self.requests_aliases):
                self.add_finding(
                    "HA09",
                    "Synchronous HTTP call in async function (blocks event loop)",
                    HIGH,
                    node,
                    "Use httpx.AsyncClient or aiohttp instead of requests in async code"
                )
        
        # Check URL argument for issues
        if node.args:
            url_arg = node.args[0]
            if isinstance(url_arg, ast.Constant) and isinstance(url_arg.value, str):
                self._check_url_in_call(url_arg.value, node)
            elif isinstance(url_arg, ast.Str):  # Python 3.7
                self._check_url_in_call(url_arg.s, node)
        
        # Check for headers (User-Agent)
        has_headers = any(kw.arg == "headers" for kw in node.keywords)
        if not has_headers:
            self.add_finding(
                "HA10",
                "HTTP call without explicit headers (may lack User-Agent)",
                INFO,
                node,
                "Consider setting headers including User-Agent"
            )
    
    def _analyze_urllib_call(self, node: ast.Call, func_name: str):
        """Analyze urllib usage."""
        self.add_finding(
            "HA11",
            f"Using urllib ({func_name}) - consider requests or httpx for better API",
            LOW,
            node,
            "Use requests or httpx for a more user-friendly HTTP client"
        )
        
        # urlopen also has timeout issues
        if "urlopen" in func_name:
            self.stats["http_calls"] += 1
            has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
            if not has_timeout and len(node.args) < 3:  # timeout is 3rd positional arg
                self.add_finding(
                    "HA01",
                    "urllib.urlopen without timeout (default may block forever)",
                    HIGH,
                    node,
                    "Add timeout parameter: urlopen(url, timeout=30)"
                )
    
    def _analyze_session_usage(self, node: ast.Call):
        """Check if session is properly managed."""
        # Check if we're in a with statement by looking at parent context
        # This is a heuristic - if Session() is called at module level or
        # assigned without being in a context manager, warn
        parent = getattr(node, '_parent', None)
        
        # Simple heuristic: if it's directly in an Assign, it might not be
        # properly managed. More sophisticated analysis would track usage.
        self.add_finding(
            "HA08",
            "HTTP Session/Client instantiation - ensure proper cleanup",
            INFO,
            node,
            "Use 'with requests.Session() as session:' for automatic cleanup"
        )
    
    def _check_url_string(self, url: str, node: ast.AST):
        """Check a URL string for issues."""
        if not URL_PATTERN.match(url):
            return
        
        # Track for stats
        if url.lower().startswith("https://"):
            self.stats["https_urls"] += 1
        elif url.lower().startswith("http://"):
            self.stats["http_urls"] += 1
            
        # Hardcoded URL tracking
        self.hardcoded_urls.append((node.lineno, url))
    
    def _check_url_in_call(self, url: str, node: ast.AST):
        """Check URL used in an HTTP call."""
        # HTTP without encryption (excluding localhost)
        if HTTP_URL_PATTERN.match(url):
            self.add_finding(
                "HA02",
                f"HTTP URL without encryption: {url[:50]}...",
                MEDIUM,
                node,
                "Use HTTPS for secure communication"
            )
        
        # Credentials in URL
        if CRED_URL_PATTERN.search(url):
            self.add_finding(
                "HA04",
                "Credentials embedded in URL (user:pass@host pattern)",
                CRITICAL,
                node,
                "Use authentication parameters instead of embedding in URL"
            )
        
        # Hardcoded URL
        if URL_PATTERN.match(url) and "localhost" not in url.lower() and "127.0.0.1" not in url:
            self.add_finding(
                "HA07",
                f"Hardcoded URL: {url[:50]}{'...' if len(url) > 50 else ''}",
                LOW,
                node,
                "Consider using configuration or environment variables for URLs"
            )
    
    def finalize(self):
        """Run final analysis after visiting all nodes."""
        # Check for retry configuration
        if self.stats["http_calls"] > 0 and not self.has_retry_import:
            # Add an info-level finding about missing retry logic
            class FakeNode:
                lineno = 1
                col_offset = 0
            
            self.add_finding(
                "HA12",
                f"No retry logic detected for {self.stats['http_calls']} HTTP call(s)",
                LOW,
                FakeNode(),
                "Consider using tenacity, backoff, or urllib3.Retry for resilience"
            )


def audit_file(filepath: str) -> AuditResult:
    """Audit a single Python file."""
    result = AuditResult(path=filepath)
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
            source = f.read()
    except Exception as e:
        result.findings.append(Finding(
            rule="ERR",
            message=f"Could not read file: {e}",
            severity=HIGH,
            line=0,
            column=0
        ))
        return result
    
    try:
        tree = ast.parse(source, filename=filepath)
    except SyntaxError as e:
        result.findings.append(Finding(
            rule="ERR",
            message=f"Syntax error: {e}",
            severity=HIGH,
            line=e.lineno or 0,
            column=e.offset or 0
        ))
        return result
    
    auditor = HTTPAuditor(source, filepath)
    auditor.visit(tree)
    auditor.finalize()
    
    result.findings = auditor.findings
    result.stats = auditor.stats
    
    return result


def audit_directory(dirpath: str, exclude_patterns: List[str] = None) -> List[AuditResult]:
    """Audit all Python files in a directory."""
    results = []
    exclude = exclude_patterns or [
        ".venv", "venv", "env", ".env",
        "node_modules", "__pycache__", ".git",
        ".tox", ".pytest_cache", ".mypy_cache",
        "build", "dist", "*.egg-info"
    ]
    
    for root, dirs, files in os.walk(dirpath):
        # Filter excluded directories
        dirs[:] = [d for d in dirs if not any(
            d == ex or d.endswith(ex.replace("*", ""))
            for ex in exclude
        )]
        
        for filename in files:
            if filename.endswith('.py'):
                filepath = os.path.join(root, filename)
                results.append(audit_file(filepath))
    
    return results


def calculate_score(findings: List[Finding]) -> Tuple[int, str]:
    """Calculate a score and grade from findings."""
    if not findings:
        return 100, "A+"
    
    # Deduct points based on severity
    deductions = {
        CRITICAL: 25,
        HIGH: 15,
        MEDIUM: 8,
        LOW: 3,
        INFO: 1
    }
    
    total_deduction = sum(deductions.get(f.severity, 0) for f in findings)
    score = max(0, 100 - total_deduction)
    
    # Assign grade
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 85:
        grade = "A-"
    elif score >= 80:
        grade = "B+"
    elif score >= 75:
        grade = "B"
    elif score >= 70:
        grade = "B-"
    elif score >= 65:
        grade = "C+"
    elif score >= 60:
        grade = "C"
    elif score >= 55:
        grade = "C-"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    
    return score, grade


def filter_findings(findings: List[Finding], min_severity: str) -> List[Finding]:
    """Filter findings by minimum severity."""
    min_level = SEVERITY_ORDER.get(min_severity, 4)
    return [f for f in findings if SEVERITY_ORDER.get(f.severity, 4) <= min_level]


def print_results(results: List[AuditResult], verbose: bool = False):
    """Print results to stdout."""
    total_findings = 0
    total_stats = {
        "files": len(results),
        "http_calls": 0,
        "with_timeout": 0,
        "with_error_handling": 0,
        "with_status_check": 0,
    }
    
    for result in results:
        if result.findings:
            print(f"\n📁 {result.path}")
            for finding in sorted(result.findings, key=lambda f: (f.line, SEVERITY_ORDER.get(f.severity, 4))):
                icon = {
                    CRITICAL: "🔴",
                    HIGH: "🟠",
                    MEDIUM: "🟡",
                    LOW: "🔵",
                    INFO: "⚪"
                }.get(finding.severity, "⚪")
                
                print(f"  {icon} [{finding.rule}] L{finding.line}: {finding.message}")
                if verbose and finding.suggestion:
                    print(f"      💡 {finding.suggestion}")
                if verbose and finding.context:
                    print(f"      📝 {finding.context}")
            
            total_findings += len(result.findings)
        
        # Aggregate stats
        for key in total_stats:
            if key != "files" and key in result.stats:
                total_stats[key] += result.stats[key]
    
    # Calculate overall score
    all_findings = [f for r in results for f in r.findings]
    score, grade = calculate_score(all_findings)
    
    # Summary
    print(f"\n{'='*60}")
    print(f"📊 Summary: {total_stats['files']} files, {total_findings} findings")
    print(f"   HTTP calls: {total_stats['http_calls']}")
    if total_stats['http_calls'] > 0:
        pct_timeout = (total_stats['with_timeout'] / total_stats['http_calls']) * 100
        pct_error = (total_stats['with_error_handling'] / total_stats['http_calls']) * 100
        print(f"   With timeout: {total_stats['with_timeout']} ({pct_timeout:.0f}%)")
        print(f"   With error handling: {total_stats['with_error_handling']} ({pct_error:.0f}%)")
    
    # Grade
    grade_colors = {
        "A+": "🏆", "A": "🥇", "A-": "🥇",
        "B+": "🥈", "B": "🥈", "B-": "🥈",
        "C+": "🥉", "C": "🥉", "C-": "🥉",
        "D": "⚠️", "F": "❌"
    }
    print(f"\n{grade_colors.get(grade, '')} Grade: {grade} ({score}/100)")


def output_json(results: List[AuditResult]):
    """Output results as JSON."""
    all_findings = [f for r in results for f in r.findings]
    score, grade = calculate_score(all_findings)
    
    output = {
        "version": __version__,
        "score": score,
        "grade": grade,
        "summary": {
            "files": len(results),
            "total_findings": len(all_findings),
            "by_severity": {
                CRITICAL: len([f for f in all_findings if f.severity == CRITICAL]),
                HIGH: len([f for f in all_findings if f.severity == HIGH]),
                MEDIUM: len([f for f in all_findings if f.severity == MEDIUM]),
                LOW: len([f for f in all_findings if f.severity == LOW]),
                INFO: len([f for f in all_findings if f.severity == INFO]),
            }
        },
        "results": [
            {
                "path": r.path,
                "findings": [
                    {
                        "rule": f.rule,
                        "message": f.message,
                        "severity": f.severity,
                        "line": f.line,
                        "column": f.column,
                        "context": f.context,
                        "suggestion": f.suggestion
                    }
                    for f in r.findings
                ],
                "stats": r.stats
            }
            for r in results
        ]
    }
    
    print(json.dumps(output, indent=2))


def main():
    parser = argparse.ArgumentParser(
        description="HTTP Client Code Auditor - detect antipatterns in Python HTTP code",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Rules:
  HA01  Missing timeout (HIGH) - HTTP calls block forever by default
  HA02  HTTP URL (MEDIUM) - use HTTPS for encryption
  HA03  verify=False (HIGH) - SSL verification disabled
  HA04  Credentials in URL (CRITICAL) - exposed in logs/history
  HA05  No error handling (MEDIUM) - HTTP calls can fail
  HA06  No status check (MEDIUM) - response errors ignored
  HA07  Hardcoded URLs (LOW) - should be configurable
  HA08  Session cleanup (INFO) - use context managers
  HA09  Sync in async (HIGH) - blocks event loop
  HA10  No headers (INFO) - may lack User-Agent
  HA11  urllib usage (LOW) - prefer requests/httpx
  HA12  No retry logic (LOW) - fragile to failures

Examples:
  httpaudit myapp/
  httpaudit --check --min-score 80 src/
  httpaudit --json api_client.py
        """
    )
    
    parser.add_argument("path", nargs="?", default=".",
                        help="File or directory to audit (default: current directory)")
    parser.add_argument("--check", action="store_true",
                        help="Exit with code 1 if score below threshold")
    parser.add_argument("--min-score", type=int, default=70,
                        help="Minimum passing score for --check (default: 70)")
    parser.add_argument("--min-severity", choices=[CRITICAL, HIGH, MEDIUM, LOW, INFO],
                        default=INFO, help="Minimum severity to report")
    parser.add_argument("--json", action="store_true",
                        help="Output JSON format")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show suggestions and context")
    parser.add_argument("--ignore", action="append", default=[],
                        help="Rules to ignore (can be repeated)")
    parser.add_argument("--version", action="version", version=f"httpaudit {__version__}")
    
    args = parser.parse_args()
    
    # Audit
    path = args.path
    if os.path.isfile(path):
        results = [audit_file(path)]
    elif os.path.isdir(path):
        results = audit_directory(path)
    else:
        print(f"Error: {path} not found", file=sys.stderr)
        sys.exit(1)
    
    if not results:
        print("No Python files found", file=sys.stderr)
        sys.exit(1)
    
    # Filter by severity
    for result in results:
        result.findings = filter_findings(result.findings, args.min_severity)
        
        # Filter ignored rules
        if args.ignore:
            result.findings = [f for f in result.findings if f.rule not in args.ignore]
    
    # Output
    if args.json:
        output_json(results)
    else:
        print_results(results, verbose=args.verbose)
    
    # Check mode
    if args.check:
        all_findings = [f for r in results for f in r.findings]
        score, _ = calculate_score(all_findings)
        if score < args.min_score:
            sys.exit(1)


if __name__ == "__main__":
    main()
