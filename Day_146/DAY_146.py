# ==========================================
# Day 146: Automated OAuth 2.0 & OIDC PKCE / Redirect-URI Security Auditor
# Purpose: Audit OAuth/OIDC client configurations for PKCE (S256) enforcement, exact HTTPS redirect URIs, and safe grant types
# ==========================================

import hashlib
import base64

print("=== AUTOMATED OAUTH 2.0 / OIDC IAM SECURITY AUDITOR ===")

DEPRECATED_GRANT_TYPES = {"implicit", "password"}

# Simulated OAuth 2.0 / OIDC Identity Provider (IdP) client registrations
oauth_client_configs = [
    {
        "client_id": "web-portal-spa-prod",
        "client_type": "public",
        "allowed_grants": ["authorization_code"],
        "pkce_required": True,
        "pkce_challenge_method": "S256",
        "redirect_uris": [
            "https://portal.corp.local/auth/callback"
        ]
    },
    {
        "client_id": "mobile-banking-ios",
        "client_type": "public",
        "allowed_grants": ["authorization_code", "implicit"],   # Vulnerable: Legacy Implicit grant enabled!
        "pkce_required": False,                                # Vulnerable: Public client missing mandatory PKCE!
        "pkce_challenge_method": "plain",                      # Vulnerable: Weak 'plain' PKCE method!
        "redirect_uris": [
            "https://*.corp.local/callback",                   # Vulnerable: Wildcard subdomain redirect URI!
            "http://api.corp.local/oauth/callback"             # Vulnerable: Insecure plaintext HTTP redirect!
        ]
    },
    {
        "client_id": "billing-backend-worker",
        "client_type": "confidential",
        "allowed_grants": ["client_credentials"],
        "pkce_required": False,                                # N/A for machine-to-machine client_credentials
        "pkce_challenge_method": None,
        "redirect_uris": []
    }
]

def verify_pkce_s256_pair(code_verifier, code_challenge):
    """Cryptographically verifies that BASE64URL(SHA256(code_verifier)) == code_challenge."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return computed_challenge == code_challenge, computed_challenge

def audit_oauth_clients(clients):
    print("[*] Auditing OAuth 2.0 / OIDC client registrations against OAuth 2.1 security baselines...\n")
    flagged_clients = 0

    for client in clients:
        cid = client["client_id"]
        ctype = client["client_type"]
        grants = client["allowed_grants"]
        pkce_req = client["pkce_required"]
        pkce_method = client["pkce_challenge_method"]
        uris = client["redirect_uris"]
        findings = []

        # 1. Check for deprecated OAuth grant types (Implicit / ROPC Password)
        bad_grants = [g for g in grants if g in DEPRECATED_GRANT_TYPES]
        if bad_grants:
            findings.append(
                f"Critical - Deprecated Grant Type(s) Enabled ({bad_grants}): Disable 'implicit' and 'password' grants; use 'authorization_code' + PKCE."
            )

        # 2. Enforce PKCE with S256 for interactive authorization_code flows
        if "authorization_code" in grants:
            if not pkce_req:
                findings.append(
                    "Critical - PKCE Not Enforced: Require Proof Key for Code Exchange (PKCE) to prevent authorization code interception."
                )
            if pkce_method != "S256":
                findings.append(
                    f"High - Weak PKCE Challenge Method ('{pkce_method}'): Enforce 'S256' (SHA-256) and reject 'plain'."
                )

        # 3. Validate Redirect URIs (exact HTTPS matching, no wildcards)
        for uri in uris:
            if "*" in uri:
                findings.append(
                    f"Critical - Wildcard Redirect URI ('{uri}'): Vulnerable to open-redirect token theft. Enforce exact URI matching."
                )
            if uri.startswith("http://") and not uri.startswith("http://localhost"):
                findings.append(
                    f"High - Plaintext HTTP Redirect URI ('{uri}'): Enforce HTTPS on all non-localhost callback URLs."
                )

        print(f"[-] Auditing OAuth Client: {cid} (Type: {ctype})")
        print(f"    ├─ Allowed Grants : {', '.join(grants)}")
        print(f"    └─ PKCE & URIs    : PKCE={pkce_req} ({pkce_method}) | {len(uris)} redirect URI(s)")

        if findings:
            flagged_clients += 1
            print(f"  🚨 [IAM / OAUTH FINDING]: {len(findings)} configuration issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [COMPLIANT]: Enforces OAuth 2.1 hardened grants, PKCE S256, and exact HTTPS callbacks.\n")

    return flagged_clients

# 1. Run OAuth 2.0 / OIDC client audit
total_flagged = audit_oauth_clients(oauth_client_configs)

# 2. Demonstrate cryptographic PKCE S256 challenge verification
print("--- CRYPTOGRAPHIC PKCE (S256) CHALLENGE VERIFICATION ---")
sample_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
is_valid, derived = verify_pkce_s256_pair(sample_verifier, expected_challenge)
print(f"  Verifier  : {sample_verifier[:18]}...")
print(f"  Challenge : {derived}")
print(f"  Match     : {'✅ Verified (Token Exchange Permitted)' if is_valid else '⛔ Mismatch (Rejected)'}")

print("\n--- OAUTH 2.0 / OIDC IAM AUDIT SUMMARY ---")
print(f"  🛡️ Total OAuth Clients Audited : {len(oauth_client_configs)}")
print(f"  ⚠️ Clients Flagged             : {total_flagged}")
print("  ✅ IAM Security Standard       : Authorization Code + PKCE (S256), exact HTTPS callbacks, zero Implicit grants.")
print("==========================================")