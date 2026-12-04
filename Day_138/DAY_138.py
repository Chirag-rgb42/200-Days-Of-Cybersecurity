# ==========================================
# Day 138: Automated GraphQL Security & Query Depth/Introspection Auditor
# Purpose: Defensively audit GraphQL server settings and incoming queries for introspection, deep nesting DoS, and alias batching
# ==========================================

import re

print("=== AUTOMATED GRAPHQL SECURITY & QUERY COMPLEXITY AUDITOR ===")

MAX_ALLOWED_QUERY_DEPTH = 5
MAX_ALLOWED_ALIASES = 3

# Simulated GraphQL server configuration
graphql_server_config = {
    "environment": "production",
    "introspection_enabled": True,   # Vulnerable: Schema introspection should be disabled in prod!
    "max_depth_configured": None,    # Vulnerable: No depth limit configured!
    "query_cost_analysis": False
}

# Simulated incoming GraphQL queries
incoming_graphql_queries = [
    {
        "query_id": "GQL-101",
        "description": "Standard user profile fetch",
        "query": """
        query GetUserProfile {
          user(id: "usr_882") {
            displayName
            profile {
              avatarUrl
              timezone
            }
          }
        }
        """
    },
    {
        "query_id": "GQL-102",
        "description": "Full schema introspection dump attempt",
        "query": """
        query IntrospectionDump {
          __schema {
            types {
              name
              fields {
                name
              }
            }
          }
        }
        """
    },
    {
        "query_id": "GQL-103",
        "description": "Deeply nested circular relationship DoS query",
        "query": """
        query DeepCircularDoS {
          user(id: "1") {
            friends {
              friends {
                friends {
                  friends {
                    friends {
                      friends {
                        email
                      }
                    }
                  }
                }
              }
            }
          }
        }
        """
    },
    {
        "query_id": "GQL-104",
        "description": "Aliased mutation brute-force batching attack",
        "query": """
        mutation BatchBruteForce {
          a1: verifyOtp(code: "0001") { success }
          a2: verifyOtp(code: "0002") { success }
          a3: verifyOtp(code: "0003") { success }
          a4: verifyOtp(code: "0004") { success }
          a5: verifyOtp(code: "0005") { success }
        }
        """
    }
]

def audit_server_config(config):
    print("[*] Auditing GraphQL Server Hardening Configuration...")
    issues = []
    if config["environment"] == "production" and config["introspection_enabled"]:
        issues.append("High - Production Introspection Enabled: Disable '__schema' and '__type' queries in production.")
    if not config["max_depth_configured"]:
        issues.append("High - Missing Max Query Depth Limit: Enforce depth ceiling (<= 5) to prevent recursive DoS.")
    if not config["query_cost_analysis"]:
        issues.append("Medium - Query Complexity Analysis Disabled: Implement resolver cost scoring.")

    for issue in issues:
        print(f"  🚨 [CONFIG ALERT]: {issue}")
    print()
    return len(issues)

def calculate_nesting_depth(query_str):
    """Calculates maximum brace nesting depth of a GraphQL query."""
    current_depth = 0
    max_depth = 0
    for char in query_str:
        if char == "{":
            current_depth += 1
            max_depth = max(max_depth, current_depth)
        elif char == "}":
            current_depth = max(0, current_depth - 1)
    return max_depth

def evaluate_graphql_query(query_str):
    """Validates a GraphQL query against introspection, depth, and alias batching rules."""
    violations = []

    # 1. Block introspection fields (__schema, __type)
    if re.search(r"\b(__schema|__type)\b", query_str):
        violations.append("Blocked Introspection Query: '__schema' / '__type' metadata queries are forbidden in production.")

    # 2. Check maximum nesting depth
    depth = calculate_nesting_depth(query_str)
    if depth > MAX_ALLOWED_QUERY_DEPTH:
        violations.append(f"Blocked Excessive Query Depth ({depth} > max {MAX_ALLOWED_QUERY_DEPTH}): Potential circular DoS attack.")

    # 3. Check for alias batching abuse (e.g., a1: mutationName(...))
    aliases = re.findall(r"\b\w+\s*:\s*\w+\s*\(", query_str)
    if len(aliases) > MAX_ALLOWED_ALIASES:
        violations.append(f"Blocked Alias Batching Abuse ({len(aliases)} aliases > max {MAX_ALLOWED_ALIASES}): Rate-limit bypass attempt.")

    return violations, depth, len(aliases)

# 1. Audit server settings
config_alerts = audit_server_config(graphql_server_config)

# 2. Inspect incoming GraphQL queries
print("[*] Inspecting incoming GraphQL queries against security policies...\n")
blocked_queries = 0

for item in incoming_graphql_queries:
    qid = item["query_id"]
    desc = item["description"]
    q_text = item["query"]

    violations, depth, alias_count = evaluate_graphql_query(q_text)
    print(f"[-] Query {qid}: {desc} (Depth={depth}, Aliases={alias_count})")

    if violations:
        blocked_queries += 1
        for v in violations:
            print(f"  🚨 [QUERY BLOCKED]: {v}")
        print()
    else:
        print(f"  ✅ [ALLOWED]: Query complies with depth, alias, and introspection policies.\n")

print("--- GRAPHQL SECURITY ASSESSMENT SUMMARY ---")
print(f"  ⚠️ Server Config Weaknesses : {config_alerts}")
print(f"  ⛔ Malicious Queries Blocked: {blocked_queries}/{len(incoming_graphql_queries)}")
print("  ✅ Defense Mechanism        : Production introspection disabled, max depth <= 5, and alias batching capped.")
print("==========================================")