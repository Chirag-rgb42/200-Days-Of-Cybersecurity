# ==========================================
# Day 137: Automated API Rate Limiting & Brute-Force Protection Auditor
# Purpose: Audit API gateway rate-limit policies and simulate sliding-window throttling against credential stuffing bursts
# ==========================================

from collections import deque

print("=== AUTOMATED API RATE LIMITING & THROTTLING AUDITOR ===")

# Simulated API Gateway endpoint throttling configurations
api_gateway_policies = [
    {
        "endpoint": "/api/v1/auth/login",
        "sensitivity": "Critical (Authentication)",
        "rate_limit_enabled": True,
        "max_requests_per_min": 5,
        "returns_retry_after_header": True
    },
    {
        "endpoint": "/api/v1/auth/verify-otp",
        "sensitivity": "Critical (MFA Verification)",
        "rate_limit_enabled": False,  # Vulnerable: No rate limit allows 6-digit OTP brute-force!
        "max_requests_per_min": None,
        "returns_retry_after_header": False
    },
    {
        "endpoint": "/api/v1/auth/reset-password",
        "sensitivity": "High (Account Recovery)",
        "rate_limit_enabled": True,
        "max_requests_per_min": 120,  # Vulnerable: Threshold far too high for password reset!
        "returns_retry_after_header": False
    }
]

def audit_gateway_rate_limits(policies):
    print("[*] Auditing API Gateway rate-limiting configurations...\n")
    policy_alerts = 0

    for item in policies:
        ep = item["endpoint"]
        sens = item["sensitivity"]
        enabled = item["rate_limit_enabled"]
        rpm = item["max_requests_per_min"]
        retry_hdr = item["returns_retry_after_header"]
        findings = []

        if not enabled or rpm is None:
            findings.append("Critical - Missing Rate Limit: Endpoint allows unlimited automated brute-force / stuffing requests.")
        elif "Critical" in sens or "High" in sens:
            if rpm > 10:
                findings.append(f"High - Excessive Quota ({rpm} req/min): Tighten sensitive auth/recovery endpoints to <= 10 req/min.")

        if enabled and not retry_hdr:
            findings.append("Low - Missing 'Retry-After' Header: Include standard HTTP 429 Retry-After guidance for legitimate clients.")

        print(f"[-] Auditing Route: {ep} [{sens}]")
        print(f"    └─ Rate Limit: {enabled} (Quota: {rpm} req/min)")

        if findings:
            policy_alerts += 1
            print(f"  🚨 [VULNERABILITY DETECTED]: {len(findings)} rate-limiting weakness(es)!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [SECURE]: Strict sliding-window quota and HTTP 429 Retry-After headers enforced.\n")

    return policy_alerts

class SlidingWindowRateLimiter:
    """Defensive sliding-window rate limiter enforcing max_requests within window_seconds."""
    def __init__(self, max_requests, window_seconds):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.client_logs = {}

    def allow_request(self, client_ip, timestamp_sec):
        history = self.client_logs.setdefault(client_ip, deque())

        # Evict timestamps outside the rolling window
        while history and (timestamp_sec - history[0]) >= self.window_seconds:
            history.popleft()

        if len(history) >= self.max_requests:
            retry_after = int(self.window_seconds - (timestamp_sec - history[0]))
            return False, f"HTTP 429 Too Many Requests (Retry-After: {retry_after}s)"

        history.append(timestamp_sec)
        return True, f"HTTP 200 OK ({len(history)}/{self.max_requests} in window)"

# 1. Run API Gateway policy audit
total_policy_issues = audit_gateway_rate_limits(api_gateway_policies)

# 2. Simulate a rapid login brute-force burst against a 5 req/60s sliding-window limiter
print("--- SLIDING-WINDOW RATE LIMITER SIMULATION (5 REQ / 60s) ---")
limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
attacker_ip = "198.51.100.42"
simulated_timestamps = [10, 12, 14, 15, 18, 19, 21, 75]

for ts in simulated_timestamps:
    allowed, status_msg = limiter.allow_request(attacker_ip, ts)
    icon = "✅" if allowed else "⛔"
    print(f"  t={ts:02d}s | IP {attacker_ip} -> {icon} {status_msg}")

print("\n--- API RATE LIMITING ASSESSMENT SUMMARY ---")
if total_policy_issues > 0:
    print(f"  ⚠️ [ALERT]: Flagged {total_policy_issues} API route(s) with missing or overly permissive rate limits!")
    print(f"     └─ Action Required: Enforce strict <= 5-10 req/min sliding-window throttling on all auth/OTP/recovery endpoints.")
else:
    print("  ✅ [SECURE]: All audited API routes enforce strong rate limiting.")

print("==========================================")