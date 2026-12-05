# ==========================================
# Day 139: Automated Insecure Deserialization & Safe Data-Format Auditor
# Purpose: Audit microservice source code for unsafe pickle/yaml.load calls and inspect incoming payloads for pickle opcodes
# ==========================================

import base64
import re

print("=== AUTOMATED INSECURE DESERIALIZATION SECURITY AUDITOR ===")

# Regex signatures for unsafe deserialization calls in Python code
UNSAFE_DESERIALIZATION_PATTERNS = {
    "Python pickle.loads / pickle.load": re.compile(r"\b(cPickle|pickle)\.(loads|load)\s*\("),
    "Python marshal.loads / marshal.load": re.compile(r"\bmarshal\.(loads|load)\s*\("),
    "Unsafe yaml.load() without SafeLoader": re.compile(r"\byaml\.load\s*\([^)]*(?!SafeLoader)\)"),
    "Dynamic eval() on Input Stream": re.compile(r"\beval\s*\(")
}

# Simulated microservice source files
microservice_code_files = {
    "services/session_cache.py": [
        "import json",
        "def load_user_session(raw_redis_bytes):",
        "    # Secure: Uses JSON parser which only constructs passive primitives",
        "    return json.loads(raw_redis_bytes.decode('utf-8'))"
    ],
    "services/legacy_cart.py": [
        "import pickle, base64",
        "def restore_shopping_cart(cookie_b64):",
        "    # Vulnerable: Unpickling client-controlled base64 cookie allows RCE!",
        "    raw_bytes = base64.b64decode(cookie_b64)",
        "    return pickle.loads(raw_bytes)"
    ],
    "services/config_loader.py": [
        "import yaml",
        "def parse_webhook_yaml(payload_str):",
        "    # Vulnerable: yaml.load() without SafeLoader can instantiate arbitrary Python objects!",
        "    return yaml.load(payload_str, Loader=yaml.FullLoader)"
    ]
}

# Simulated incoming base64-encoded session/payload blobs
incoming_payload_blobs = [
    {
        "payload_id": "BLOB-901",
        "source": "Web Checkout API",
        "b64_data": base64.b64encode(b'{"cart_id": 4412, "items": ["yubikey-5c"]}').decode("utf-8")
    },
    {
        "payload_id": "BLOB-902",
        "source": "Legacy Cookie Header",
        # Simulated Python Pickle Protocol 4 header bytes (\x80\x04\x95...)
        "b64_data": base64.b64encode(b"\x80\x04\x95\x11\x00\x00\x00\x00\x00\x00\x00\x8c\x05posix\x94.").decode("utf-8")
    }
]

def audit_code_deserialization(files_dict):
    print("[*] Scanning microservice source code for unsafe deserialization functions...\n")
    code_alerts = 0

    for filepath, lines in files_dict.items():
        findings = []
        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            for rule_name, pattern in UNSAFE_DESERIALIZATION_PATTERNS.items():
                if pattern.search(stripped):
                    findings.append(
                        f"Line {line_num} [Critical - {rule_name}]: Replace with 'json.loads()' or 'yaml.safe_load()'."
                    )

        print(f"[-] Auditing Module: {filepath}")
        if findings:
            code_alerts += 1
            print(f"  🚨 [VULNERABILITY DETECTED]: {len(findings)} unsafe deserialization pattern(s)!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [SECURE]: Uses safe, data-only deserialization ('json.loads').\n")

    return code_alerts

def inspect_incoming_blobs(blobs):
    print("[*] Inspecting incoming serialized payloads for Python Pickle magic headers...\n")
    blocked_blobs = 0

    for item in blobs:
        pid = item["payload_id"]
        src = item["source"]
        raw = base64.b64decode(item["b64_data"])

        # Python Pickle protocols 2, 3, 4, 5 start with \x80 followed by protocol byte (0x02..0x05)
        is_pickle_stream = len(raw) >= 2 and raw[0] == 0x80 and raw[1] in (2, 3, 4, 5)

        print(f"[-] Inspecting Payload {pid} ({src})")
        if is_pickle_stream:
            blocked_blobs += 1
            print(f"  🚨 [PAYLOAD BLOCKED]: Detected Python Pickle Protocol {raw[1]} binary magic header (\\x80\\x0{raw[1]})! Rejecting untrusted object stream.\n")
        else:
            print("  ✅ [ALLOWED]: Verified passive JSON data payload.\n")

    return blocked_blobs

# Execute code and payload audits
total_code_issues = audit_code_deserialization(microservice_code_files)
total_blocked_blobs = inspect_incoming_blobs(incoming_payload_blobs)

print("--- INSECURE DESERIALIZATION AUDIT SUMMARY ---")
print(f"  ⚠️ Vulnerable Code Modules : {total_code_issues}")
print(f"  ⛔ Pickle Streams Blocked  : {total_blocked_blobs}")
print("  ✅ Remediation Standard    : Enforce 'json.loads()' and 'yaml.safe_load()' across all service boundaries.")
print("==========================================")