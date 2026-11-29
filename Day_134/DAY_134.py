# ==========================================
# Day 134: Automated Cross-Site Scripting (XSS) & Output Encoding Auditor
# Purpose: Audit web templates and rendering functions for unsafe HTML bypasses and unescaped XSS vectors
# ==========================================

import html
import re

print("=== AUTOMATED XSS & HTML OUTPUT ENCODING AUDITOR ===")

# Regex signatures for unsafe template auto-escape bypasses and dangerous HTML sinks
UNSAFE_TEMPLATE_SINKS = {
    "Jinja2 '| safe' Bypass": re.compile(r"\{\{\s*[^}]+\|\s*safe\s*\}\}", re.IGNORECASE),
    "Explicit Markup() Wrapper": re.compile(r"\bMarkup\s*\(", re.IGNORECASE),
    "Raw DOM innerHTML Assignment": re.compile(r"\.innerHTML\s*=", re.IGNORECASE),
    "React dangerouslySetInnerHTML": re.compile(r"dangerouslySetInnerHTML", re.IGNORECASE)
}

# Dangerous XSS payload indicators in rendered HTML output
UNESCAPED_XSS_PATTERNS = re.compile(
    r"(<script\b|javascript:|on(error|load|click|mouseover)\s*=)",
    re.IGNORECASE
)

# Simulated web templates and rendering snippets
web_templates = {
    "templates/profile_bio.html": [
        "<div class='user-card'>",
        "  <h2>{{ user.display_name }}</h2>",
        "  <!-- Vulnerable: '| safe' disables Jinja2 auto-escaping on user-controlled bio! -->",
        "  <p class='bio'>{{ user.bio_text | safe }}</p>",
        "</div>"
    ],
    "templates/search_results.html": [
        "<section class='results'>",
        "  <!-- Secure: Standard Jinja2 auto-escaping converts < and > into safe HTML entities -->",
        "  <h3>Showing results for: {{ search_query }}</h3>",
        "</section>"
    ],
    "static/js/notifications.js": [
        "function renderBanner(alertMsg) {",
        "  // Vulnerable: Direct innerHTML assignment allows DOM-based XSS!",
        "  document.getElementById('banner').innerHTML = alertMsg;",
        "}"
    ]
}

def audit_templates_for_xss(templates_dict):
    print("[*] Scanning web templates and UI scripts for XSS auto-escape bypasses...\n")
    xss_alerts = 0

    for filepath, lines in templates_dict.items():
        findings = []

        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            for sink_name, pattern in UNSAFE_TEMPLATE_SINKS.items():
                if pattern.search(stripped):
                    findings.append(
                        f"Line {line_num} [High - {sink_name}]: Disables contextual HTML escaping on dynamic content."
                    )

        print(f"[-] Auditing Template/Script: {filepath}")
        if findings:
            xss_alerts += 1
            print(f"  🚨 [VULNERABILITY DETECTED]: {len(findings)} XSS sink(s) found!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [SECURE]: Template relies on default contextual auto-escaping.\n")

    return xss_alerts

def demonstrate_safe_encoding(untrusted_input):
    """Demonstrates proper HTML entity encoding vs. raw unescaped rendering."""
    escaped_output = html.escape(untrusted_input, quote=True)
    is_escaped_safe = not bool(UNESCAPED_XSS_PATTERNS.search(escaped_output))
    return escaped_output, is_escaped_safe

# Execute the template XSS audit
total_vulnerable = audit_templates_for_xss(web_templates)

# Verify output encoding behavior against a sample XSS payload
sample_payload = '<img src=x onerror="alert(document.cookie)">'
safe_html, passed_check = demonstrate_safe_encoding(sample_payload)

print("--- OUTPUT ENCODING VERIFICATION ---")
print(f"  🧪 Untrusted Input : {sample_payload}")
print(f"  🛡️ Escaped Output  : {safe_html}")
print(f"  ✅ XSS Neutralized : {passed_check}\n")

print("--- XSS & OUTPUT ENCODING AUDIT SUMMARY ---")
if total_vulnerable > 0:
    print(f"  ⚠️ [ALERT]: Flagged {total_vulnerable} template/UI file(s) bypassing HTML auto-escaping!")
    print(f"     └─ Action Required: Remove '| safe' and 'innerHTML' sinks, use 'textContent', or sanitize rich HTML with an allowlist sanitizer.")
else:
    print("  ✅ [SECURE]: All audited templates enforce contextual output encoding.")

print("==========================================")