# ==========================================
# Day 154: Automated OAuth Refresh Token Reuse & Sender-Constrained Token Auditor
# Purpose: Audit refresh token rotation/reuse events, sender-constrained (DPoP/mTLS cnf) bindings, and token lifetimes
# ==========================================

print("=== AUTOMATED REFRESH TOKEN REUSE & SENDER-BINDING AUDITOR ===")

MAX_REFRESH_TTL_DAYS = 30

# Simulated refresh token rotation & exchange events
refresh_token_events = [
    {
        "event_id": "RT-501",
        "family_id": "fam_alice_web_01",
        "client_id": "web-portal-spa-prod",
        "token_id": "rt_v1",
        "is_already_rotated": False,
        "refresh_ttl_days": 14,
        "requested_scopes": ["openid", "profile", "orders:read"],
        "granted_scopes": ["openid", "profile", "orders:read"]
    },
    {
        "event_id": "RT-502",
        "family_id": "fam_alice_web_01",
        "client_id": "web-portal-spa-prod",
        "token_id": "rt_v1",
        "is_already_rotated": True,     # Critical: Replay of already-rotated refresh token!
        "refresh_ttl_days": 14,
        "requested_scopes": ["openid", "profile", "orders:read"],
        "granted_scopes": ["openid", "profile", "orders:read"]
    },
    {
        "event_id": "RT-503",
        "family_id": "fam_bob_mobile_09",
        "client_id": "mobile-app-ios",
        "token_id": "rt_v3",
        "is_already_rotated": False,
        "refresh_ttl_days": 180,        # High: Excessive 180-day refresh token lifetime!
        "requested_scopes": ["openid", "payments:write"],
        "granted_scopes": ["openid", "payments:write", "admin:all"]  # Critical: Scope escalation!
    }
]

# Simulated access token presentations with sender-constraint (cnf) metadata
access_token_presentations = [
    {
        "request_id": "REQ-801",
        "client_id": "payments-worker",
        "binding_type": "DPoP",
        "token_cnf_jkt": "jkt_sha256_998877",
        "proof_jkt": "jkt_sha256_998877"
    },
    {
        "request_id": "REQ-802",
        "client_id": "external-partner-api",
        "binding_type": "None",
        "token_cnf_jkt": None,
        "proof_jkt": None
    },
    {
        "request_id": "REQ-803",
        "client_id": "web-portal-spa-prod",
        "binding_type": "DPoP",
        "token_cnf_jkt": "jkt_sha256_112233",
        "proof_jkt": "jkt_sha256_aaabbb"         # Mismatch: Proof key does not match token binding!
    }
]

def audit_refresh_events(events):
    print("[*] Auditing refresh token rotation, reuse detection, TTLs, and scopes...\n")
    flagged_events = 0
    revoked_families = set()

    for ev in events:
        eid = ev["event_id"]
        fam = ev["family_id"]
        findings = []

        if ev["is_already_rotated"]:
            revoked_families.add(fam)
            findings.append(
                f"Critical - Refresh Token Reuse Detected ('{ev['token_id']}'): Revoke entire token family '{fam}' immediately!"
            )
        if ev["refresh_ttl_days"] > MAX_REFRESH_TTL_DAYS:
            findings.append(
                f"High - Long Refresh TTL ({ev['refresh_ttl_days']}d > {MAX_REFRESH_TTL_DAYS}d): Enforce <= {MAX_REFRESH_TTL_DAYS}d lifetime."
            )
        extra_scopes = set(ev["granted_scopes"]) - set(ev["requested_scopes"])
        if extra_scopes:
            findings.append(
                f"Critical - Unrequested Scope Escalation ({sorted(extra_scopes)}): Granted scopes exceed requested scopes."
            )

        print(f"[-] Event: {eid} | Family: {fam} | Token: {ev['token_id']} (TTL: {ev['refresh_ttl_days']}d)")
        if findings:
            flagged_events += 1
            print(f"  🚨 [REFRESH TOKEN ALERT]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [REFRESH TOKEN VALID]: Fresh single-use token within TTL and scope bounds.\n")

    return flagged_events, revoked_families

def audit_sender_constraints(tokens):
    print("[*] Auditing access token sender constraints (DPoP / mTLS cnf binding)...\n")
    flagged_tokens = 0

    for tok in tokens:
        rid = tok["request_id"]
        btype = tok["binding_type"]
        findings = []

        if btype == "None" or not tok["token_cnf_jkt"]:
            findings.append(
                "High - Unconstrained Bearer Token: Token lacks DPoP/mTLS sender binding; vulnerable to replay if leaked."
            )
        elif tok["token_cnf_jkt"] != tok["proof_jkt"]:
            findings.append(
                f"Critical - Sender Key Mismatch (cnf='{tok['token_cnf_jkt']}' != proof='{tok['proof_jkt']}'): Reject replayed token."
            )

        print(f"[-] Request: {rid} | Client: {tok['client_id']} | Binding: {btype}")
        if findings:
            flagged_tokens += 1
            print(f"  🚨 [SENDER-BINDING ALERT]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [SENDER BOUND]: Proof-of-possession key thumbprint matches token 'cnf'.\n")

    return flagged_tokens

rt_alerts, revoked = audit_refresh_events(refresh_token_events)
sender_alerts = audit_sender_constraints(access_token_presentations)

print("--- REFRESH TOKEN & SENDER-CONSTRAINT SUMMARY ---")
print(f"  ⚠️ Refresh Events Flagged : {rt_alerts}/{len(refresh_token_events)}")
print(f"  🔒 Token Families Revoked : {len(revoked)} ({sorted(revoked) if revoked else 'none'})")
print(f"  ⚠️ Token Requests Flagged : {sender_alerts}/{len(access_token_presentations)}")
print("  ✅ Token Security Baseline : Rotation + reuse family revocation + DPoP/mTLS sender binding.")
print("=================================================")
