# Project Awavs

**Advanced Web Application Vulnerability Scanner**

Project Awavs is a comprehensive and intelligent web application security scanner designed to detect deep and complex vulnerabilities, including blind SQL injection, SSRF, DOM-based XSS, and more. Leveraging a headless browser and out-of-band techniques, it automates discovery, payload injection, and proof-of-concept generation for both traditional and modern web apps.

---

## Features

### 1. Crawling & Discovery
- **Auth-aware crawler**: Supports form-based login, session cookies, OAuth flows, and Basic authentication.
- **SPA & JS rendering**: Uses a headless browser to execute JavaScript and discover dynamically loaded routes and endpoints.
- **Form & input discovery**: Identifies GET, POST, JSON body, GraphQL queries, and multipart forms.
- **JavaScript code parsing**: Extracts hidden API endpoints and parameters from inline scripts and network requests.
- **Mutation observers**: Detects dynamically added DOM elements for scanning.

### 2. Payload Injection & Testing
- **Context-aware payload generation** tailored to HTML, JS, URLs, and queries.
- **Blind/time-based techniques** including time delays and boolean-based blind SQLi detection.
- **Header manipulation** tests such as Host header injection and X-Forwarded-For.
- **JSON/XML body fuzzing** for APIs and GraphQL endpoints.

### 3. Out-of-Band (OOB) Vulnerability Detection
- Custom OOB service generating unique subdomains/tokens for each test.
- Blind SSRF detection confirmed via server-side callbacks.
- Blind XSS testing using victim browser callbacks.
- Detection of SSTI and template injection via DNS/HTTP callbacks.

### 4. Vulnerability Detection Types
- Blind SQL Injection (time, boolean, error-based).
- Reflected, Stored, and DOM-based XSS.
- Server-Side Request Forgery (SSRF).
- Path Traversal.
- Open Redirects.
- CORS misconfiguration.
- Host Header Injection.
- Unsafe File Upload detection.

### 5. Proof-of-Concept (PoC) Automation
- Auto-generated reproduction steps and exploit scripts (curl, browser automation).
- Screenshots and video captures of successful exploitation.
- Replay mode to rerun PoCs safely on demand.

### 6. Reporting & Visualization
- Interactive web dashboard displaying live scan progress and vulnerability details.
- Evidence viewer with network logs, console logs, screenshots, and OOB receipts.
- Exportable reports in PDF, HTML, and JSON formats with CVSS scoring and remediation advice.
- Comparative scans to track vulnerability changes over time.

### 7. Safety & Compliance
- Legal consent gate requiring explicit user confirmation before scanning.
- Rate limiting to avoid overwhelming targets.
- Safe mode disabling destructive payloads by default.

### 8. Intelligent Payload Mutation
- Adaptive payloads evolving based on target’s filtering behavior.
- Grammar-guided and encoded payload variations to evade Web Application Firewalls (WAFs).

### 9. Attack Path Correlation
- Automatic linking of multi-step vulnerabilities into attack chains.
- Example: Low-privilege login → parameter tampering → privilege escalation.

### 10. Browser-Level Instrumentation
- JavaScript execution hooks for deep DOM-based XSS detection.
- High-precision timers for detecting subtle time-based vulnerabilities.

### 11. Plugin/Extension System
- Support for external modules for specialized scans (OAuth, JWT cracking, SAML, GraphQL).
- Enables community and third-party vulnerability checks.

### 12. Exploit Replay & Demonstration Mode
- One-click replay with live or recorded browser sessions.
- Allows visualization of vulnerabilities without rerunning full scans.

---

## Why Project Arachne?

Project Arachne goes beyond conventional scanners by combining intelligent crawling, context-aware payload generation, and out-of-band detection mechanisms. Its rich automation of proof-of-concept generation and comprehensive reporting make it an essential tool for security researchers, pentesters, and development teams focused on building safer web applications.


---
