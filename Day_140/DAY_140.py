# ==========================================
# Day 140 (MILESTONE): Unified AppSec & DevSecOps Release-Gate Security Suite
# Purpose: Orchestrate multi-layer AppSec, API, Supply Chain, and DevSecOps checks into a unified production release gate
# ==========================================

import math
import re

print("=================================================================")
print("   DAY 140 MILESTONE: UNIFIED APPSEC & DEVSECOPS RELEASE SUITE   ")
print("=================================================================")

# Simulated microservice deployment bundle audited prior to production release
deployment_bundle = {
    "service_name": "payments-gateway-service",
    "release_tag": "v2.14.0-rc1",
    "supply_chain_and_cicd": {
        "unpinned_github_actions": ["actions/checkout@main"],       # Medium: Unpinned mutable tag
        "unverified_external_packages": [],                         # Pass: SBOM hashes verified
        "detected_secret_strings": ["tok_sim_99a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4"]  # Critical: High-entropy secret!
    },
    "source_and_injection_sast": {
        "sql_queries": [
            "cursor.execute('SELECT id, amount FROM txns WHERE user_id = %s', (uid,))",
            "cursor.execute(f'SELECT * FROM audit WHERE ref = {ref_id}')"  # Critical: Unparameterized SQLi!
        ],
        "deserialization_calls": ["json.loads(payload)"],           # Pass: Safe data-only parser
        "template_sinks": ["{{ receipt.summary }}"]                 # Pass: Auto-escaped output
    },
    "api_and_auth_controls": {
        "jwt_algorithms_allowed": ["RS256"],                        # Pass: Strong asymmetric JWT signing
        "cors_allow_origin": "https://checkout.corp.local",         # Pass: Strict origin allowlist
        "bola_ownership_enforced": False,                           # Critical: Missing object ownership check!
        "auth_rate_limit_rpm": 5                                    # Pass: Strict 5 req/min throttling
    },
    "container_and_iac_posture": {
        "dockerfile_runs_as_root": False,                           # Pass: Non-root container user
        "public_s3_buckets": 0                                      # Pass: No public storage buckets
    }
}

def shannon_entropy(data):
    """Calculates Shannon entropy to identify high-randomness hardcoded credentials."""
    if not data:
        return 0.0
    entropy = 0.0
    for char in set(data):
        p_x = data.count(char) / len(data)
        entropy -= p_x * math.log2(p_x)
    return entropy

def run_unified_release_gate(bundle):
    print(f"[*] Target Microservice : {bundle['service_name']} ({bundle['release_tag']})")
    print("[*] Running 4-Domain AppSec & DevSecOps Security Gate Checks...\n")

    score = 100
    critical_blockers = []
    warnings = []

    # --- DOMAIN 1: Supply Chain, CI/CD & Secret Hygiene ---
    sc = bundle["supply_chain_and_cicd"]
    for secret in sc["detected_secret_strings"]:
        if shannon_entropy(secret) >= 3.8:
            score -= 30
            critical_blockers.append("[Supply Chain / Secrets] Critical: High-entropy live API secret committed in repository.")
    if sc["unpinned_github_actions"]:
        score -= 10
        warnings.append(f"[CI/CD Security] Medium: Unpinned GitHub Action(s) detected ({sc['unpinned_github_actions']}). Pin to full commit SHA.")

    # --- DOMAIN 2: SAST Code, Injection & Deserialization ---
    sast = bundle["source_and_injection_sast"]
    for query in sast["sql_queries"]:
        if re.search(r"execute\(\s*f['\"]", query):
            score -= 25
            critical_blockers.append("[AppSec / SAST] Critical: Unparameterized f-string SQL query vulnerable to SQL Injection.")
    for call in sast["deserialization_calls"]:
        if "pickle.loads" in call or "yaml.load(" in call:
            score -= 25
            critical_blockers.append(f"[AppSec / SAST] Critical: Unsafe deserialization call ({call}).")

    # --- DOMAIN 3: API Security, Auth & Access Control ---
    api = bundle["api_and_auth_controls"]
    if "none" in [a.lower() for a in api["jwt_algorithms_allowed"]]:
        score -= 25
        critical_blockers.append("[API / Auth] Critical: JWT 'none' signature bypass allowed.")
    if not api["bola_ownership_enforced"]:
        score -= 25
        critical_blockers.append("[API / OWASP #1] Critical: Missing Broken Object-Level Authorization (BOLA/IDOR) ownership verification.")
    if api["auth_rate_limit_rpm"] > 10:
        score -= 10
        warnings.append("[API / Availability] Medium: Authentication rate limit exceeds 10 req/min.")

    # --- DOMAIN 4: Container & Cloud IaC Hardening ---
    infra = bundle["container_and_iac_posture"]
    if infra["dockerfile_runs_as_root"]:
        score -= 15
        warnings.append("[Container Security] High: Container executes as root user.")
    if infra["public_s3_buckets"] > 0:
        score -= 25
        critical_blockers.append("[IaC / Cloud] Critical: Publicly exposed S3 storage bucket detected.")

    final_score = max(0, score)
    return final_score, critical_blockers, warnings

# Execute the Unified Milestone Suite
readiness_score, blockers, advisory_warnings = run_unified_release_gate(deployment_bundle)

print("--- DOMAIN AUDIT FINDINGS ---")
if blockers:
    print("  🚨 CRITICAL RELEASE BLOCKERS:")
    for b in blockers:
        print(f"     └─ {b}")
if advisory_warnings:
    print("  ⚠️  NON-BLOCKING SECURITY WARNINGS:")
    for w in advisory_warnings:
        print(f"     └─ {w}")

print("\n=================================================================")
print(f"  📊 APPSEC READINESS SCORE : {readiness_score} / 100")
if blockers or readiness_score < 80:
    print("  ⛔ RELEASE GATE DECISION  : BLOCKED (Production deployment denied)")
    print("     └─ Remediation Required: Resolve all Critical blockers and achieve >= 80/100 score.")
else:
    print("  ✅ RELEASE GATE DECISION  : APPROVED (Cleared for production rollout)")
print("=================================================================")