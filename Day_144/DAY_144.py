# ==========================================
# Day 144: Automated Symmetric Encryption & Nonce/IV Reuse Auditor
# Purpose: Audit symmetric encryption configurations and emitted IV/nonce streams for ECB mode, weak keys, and nonce reuse
# ==========================================

print("=== AUTOMATED SYMMETRIC ENCRYPTION & NONCE/IV AUDITOR ===")

APPROVED_AEAD_MODES = {"AES-256-GCM", "CHACHA20-POLY1305"}

# Simulated microservice symmetric encryption configurations and recent IV/nonce logs (hex-encoded)
encryption_services_audit = [
    {
        "service": "vault-token-encryptor",
        "cipher_mode": "AES-256-GCM",
        "key_bits": 256,
        "nonce_source": "secrets.token_bytes(12)",
        "recent_nonces_hex": [
            "a1b2c3d4e5f60718293a4b5c",
            "9f8e7d6c5b4a3f2e1d0c9b8a",
            "112233445566778899aabbcc"
        ]
    },
    {
        "service": "legacy-pii-archiver",
        "cipher_mode": "AES-128-ECB",          # Vulnerable: Deterministic ECB mode leaks data patterns!
        "key_bits": 128,
        "nonce_source": "None (ECB stateless)",
        "recent_nonces_hex": []
    },
    {
        "service": "telemetry-stream-packer",
        "cipher_mode": "AES-256-GCM",
        "key_bits": 256,
        "nonce_source": "static_config_iv",
        "recent_nonces_hex": [
            "deadbeefcafebabe12345678",
            "00112233445566778899aabb",
            "deadbeefcafebabe12345678"          # Critical: Reused GCM nonce under the same key!
        ]
    }
]

def audit_symmetric_encryption(services):
    print("[*] Auditing symmetric encryption modes, key sizes, and nonce uniqueness...\n")
    flagged_services = 0

    for svc in services:
        name = svc["service"]
        mode = svc["cipher_mode"].upper()
        key_bits = svc["key_bits"]
        nonces = svc["recent_nonces_hex"]
        findings = []

        # 1. Check cipher mode for ECB or non-AEAD modes
        if "ECB" in mode:
            findings.append(
                f"Critical - Deterministic ECB Mode ('{mode}'): Leaks plaintext block patterns. Migrate immediately to AES-256-GCM."
            )
        elif mode not in APPROVED_AEAD_MODES:
            findings.append(
                f"High - Non-AEAD Cipher Mode ('{mode}'): Lacks built-in ciphertext integrity authentication. Use AES-256-GCM or ChaCha20-Poly1305."
            )

        # 2. Check symmetric key size
        if key_bits < 256:
            findings.append(
                f"Medium - Sub-256-bit Key Size ({key_bits}-bit): Upgrade symmetric data-encryption keys to 256 bits."
            )

        # 3. Check for fatal Nonce / IV reuse across encrypted messages
        if nonces:
            seen = set()
            duplicates = set()
            for n in nonces:
                if n in seen:
                    duplicates.add(n)
                seen.add(n)

            if duplicates:
                findings.append(
                    f"Critical - Nonce/IV Reuse Detected ({list(duplicates)}): Reusing a GCM nonce breaks confidentiality and authentication! Use CSPRNG 'secrets.token_bytes(12)'."
                )

        print(f"[-] Auditing Service: {name}")
        print(f"    ├─ Cipher & Key : {mode} ({key_bits}-bit)")
        print(f"    └─ Nonce Source : {svc['nonce_source']} ({len(nonces)} sampled)")

        if findings:
            flagged_services += 1
            print(f"  🚨 [CRYPTO FINDING]: {len(findings)} symmetric encryption issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [SECURE]: Enforces 256-bit AEAD encryption with unique CSPRNG nonces.\n")

    return flagged_services

# Execute the Symmetric Encryption & Nonce audit
total_flagged = audit_symmetric_encryption(encryption_services_audit)

print("--- SYMMETRIC ENCRYPTION AUDIT SUMMARY ---")
print(f"  🛡️ Total Services Audited : {len(encryption_services_audit)}")
print(f"  ⚠️ Services Flagged       : {total_flagged}")
print("  ✅ Cryptographic Standard : AES-256-GCM or ChaCha20-Poly1305 with unique 96-bit CSPRNG nonces.")
print("==========================================")