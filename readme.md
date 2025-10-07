# Project Awavs

**Advanced Web Application Vulnerability Scanner**

Project Awavs is an intelligent, orchestrated web application security scanner designed to find complex vulnerabilities by integrating best-in-class open-source tools and adding unique analysis capabilities. It moves beyond simple pattern matching to provide deep, contextual security insights.

---

## Core Philosophy

Instead of reinventing the wheel, Awavs acts as an intelligent orchestrator. It uses a superior crawling engine to map modern applications and then deploys specialized, industry-leading tools like **Nuclei**, **SQLmap**, and **Dalfox** to perform deep analysis. Its uniqueness comes from layering this with custom logic for business-logic flaws, JavaScript analysis, and attack path correlation.

## Unique & Standout Features

*   **Attack Path Correlation**: Automatically links individual vulnerabilities into logical, multi-step attack chains, showing the *real* business impact of a finding (e.g., "Stored XSS leads to Admin Account Takeover").
*   **JavaScript Security Analysis**: Statically analyzes client-side JavaScript code to find vulnerabilities that active scanners miss, such as hardcoded API keys and insecure `postMessage` implementations.
*   **Deep API & SPA Crawling**: Leverages a headless browser (Playwright) to execute JavaScript, discovering the full attack surface of modern Single-Page Applications (SPAs) and their hidden API endpoints.
*   **Intelligent Tool Orchestration**: Deploys the best tool for each vulnerability class for maximum accuracy and depth:
    *   **Nuclei** for broad, fast scanning of thousands of CVEs, misconfigurations, and common vulnerabilities (SSRF, SSTI, etc.).
    *   **SQLmap** for exhaustive, world-class SQL Injection detection (including complex blind and out-of-band techniques).
    *   **Dalfox** for advanced, context-aware XSS scanning (Reflected, Stored, DOM-based, and Blind XSS).
    *   **Subfinder** for comprehensive subdomain enumeration.
*   **Custom Logic Checks**: Targets vulnerabilities that generic tools often miss, such as Broken Object Level Authorization (BOLA/IDOR), Mass Assignment, and weak JWT secrets.

## Standard Features

*   **Modern Web UI**: An interactive dashboard to launch, manage, and review scans.
*   **Out-of-Band (OOB) Detection**: A dedicated service for confirming blind, asynchronous vulnerabilities.
*   **AI-Powered Analysis**: Uses Google Gemini to provide explanations and remediation advice for findings.
*   **Comprehensive Reporting**: Detailed, exportable reports with evidence and Proof-of-Concept commands.
*   **Flexible Authentication**: Supports scans requiring Session Cookies, Form-based Logins, and Bearer Tokens.

---

## Why Project Awavs?

Awavs is designed for the modern web. Where other scanners struggle with JavaScript-heavy applications or fail to connect the dots between findings, Awavs excels. It combines the raw power of the best open-source security tools with a layer of intelligent analysis that understands *how* vulnerabilities can be chained together, providing a more accurate and actionable picture of an application's security posture.