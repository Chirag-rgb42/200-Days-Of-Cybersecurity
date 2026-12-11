# ==========================================
# Day 143: Automated Password Hashing & Key Derivation Function (KDF) Auditor
# Purpose: Audit stored credential hash formats and KDF parameters for weak algorithms, missing salts, and low work factors
# ==========================================

import re

print("=== AUTOMATED PASSWORD HASHING & KDF SECURITY AUDITOR ===")

# Recommended OWASP minimums
MIN_BCRYPT_COST = 12
MIN_PBKDF2_ITERATIONS = 600000
MIN_ARGON2_MEMORY_KIB = 19456  # ~19 MiB

# Simulated IAM credential store records (algorithm prefixes and parameters)
credential_store_records = [
    {
        "account": "admin_alice",
        "hash_string": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXJhbmRvbXNhbHQ$9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"
    },
    {
        "account": "ops_bob",
        "hash_string": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    },
    {
        "account": "legacy_charlie",
        "hash_string": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"  # Vulnerable: Raw unsalted SHA-256!
    },
    {
        "account": "service_dave",
        "hash_string": "$2b$08$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"  # Vulnerable: Low bcrypt cost factor (08 < 12)!
    },
    {
        "account": "portal_eve",
        "hash_string": "pbkdf2:sha256:150000$AbCdEfGh12345678$a1b2c3d4e5f60718293a4b5c6d7e8f90"  # Vulnerable: Low PBKDF2 iterations!
    }
]

def audit_password_hash(record):
    """Evaluates a stored password hash string against modern OWASP KDF standards."""
    account = record["account"]
    h_str = record["hash_string"]
    findings = []

    # 1. Argon2id check
    if h_str.startswith("$argon2id$"):
        mem_match = re.search(r"m=(\d+)", h_str)
        mem_kib = int(mem_match.group(1)) if mem_match else 0
        if mem_kib < MIN_ARGON2_MEMORY_KIB:
            findings.append(f"Medium - Argon2id Memory Too Low ({mem_kib} KiB < {MIN_ARGON2_MEMORY_KIB} KiB).")
        return account, "Argon2id (Memory-Hard KDF)", findings

    # 2. bcrypt check
    if h_str.startswith(("$2a$", "$2b$", "$2y$")):
        parts = h_str.split("$")
        cost = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        if cost < MIN_BCRYPT_COST:
            findings.append(
                f"High - Weak bcrypt Work Factor (cost={cost} < {MIN_BCRYPT_COST}): Increase cost factor to slow GPU brute-force."
            )
        return account, f"bcrypt (cost={cost})", findings

    # 3. PBKDF2-HMAC-SHA256 check
    if h_str.startswith("pbkdf2:sha256:"):
        iter_match = re.search(r"pbkdf2:sha256:(\d+)", h_str)
        iterations = int(iter_match.group(1)) if iter_match else 0
        if iterations < MIN_PBKDF2_ITERATIONS:
            findings.append(
                f"High - Insufficient PBKDF2 Iterations ({iterations:,} < {MIN_PBKDF2_ITERATIONS:,}): Upgrade iteration count or migrate to Argon2id."
            )
        return account, f"PBKDF2-SHA256 ({iterations:,} iters)", findings

    # 4. Detect raw unsalted hex hashes (MD5 = 32 chars, SHA-1 = 40 chars, SHA-256 = 64 chars)
    if re.fullmatch(r"[0-9a-fA-F]{32}", h_str):
        findings.append("Critical - Raw Unsalted MD5 Hash: Broken cryptographic hash with no salt. Force immediate password reset + Argon2id.")
        return account, "Raw MD5 (Unsalted)", findings
    if re.fullmatch(r"[0-9a-fA-F]{40}", h_str):
        findings.append("Critical - Raw Unsalted SHA-1 Hash: Deprecated fast hash with no salt. Migrate immediately to Argon2id.")
        return account, "Raw SHA-1 (Unsalted)", findings
    if re.fullmatch(r"[0-9a-fA-F]{64}", h_str):
        findings.append("Critical - Raw Unsalted SHA-256 Hash: Fast general-purpose hash vulnerable to GPU cracking. Migrate to salted Argon2id.")
        return account, "Raw SHA-256 (Unsalted)", findings

    findings.append("High - Unrecognized or Legacy Hash Format: Audit authentication storage pipeline.")
    return account, "Unknown Format", findings

def run_kdf_audit(records):
    print("[*] Auditing IAM credential store hashes against OWASP KDF standards...\n")
    weak_accounts = 0

    for rec in records:
        acct, kdf_type, issues = audit_password_hash(rec)
        print(f"[-] Account: {acct} | Detected Scheme: {kdf_type}")
        if issues:
            weak_accounts += 1
            for issue in issues:
                print(f"  🚨 [CRYPTO FINDING]: {issue}")
            print()
        else:
            print("  ✅ [SECURE]: Strong salted KDF with compliant work factor.\n")

    return weak_accounts

# Execute the Password Hashing & KDF audit
total_weak = run_kdf_audit(credential_store_records)

print("--- PASSWORD HASHING & KDF AUDIT SUMMARY ---")
print(f"  🛡️ Total Accounts Audited : {len(credential_store_records)}")
print(f"  ⚠️ Weak Hashes Flagged    : {total_weak}")
print("  ✅ Cryptographic Standard : Salted Argon2id (m>=19MiB) or bcrypt (cost>=12) enforced.")
print("==========================================")