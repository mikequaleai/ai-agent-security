from datetime import datetime
import json

try:
    with open("access_rules.json", "r") as file:
        rules = json.load(file)
except FileNotFoundError:
    print("ERROR: access_rules.json was not found")
    rules = {"permissions": {}, "actions": {}}

except json.JSONDecodeError:
    print("ERROR: access_rules.json contains invalid JSON")
    rules = {"permissions": {}, "actions": {}}

try:
 with open("access_requests.json", "r") as file:
        requests_from_file = json.load(file)
except FileNotFoundError:
    print("ERROR: access_requests.json was not found")
    requests_from_file = []
except json.JSONDecodeError:
    print("ERROR: access_requests.json contains invalid JSON")
    requests_from_file = []

    print("Requests loaded from JSON:", len(requests_from_file))
permissions = rules["permissions"]
actions = rules["actions"]

def log_access(role, resource, action, result):
    with open("access_log.txt", "a") as log_file:
        log_file.write(f"{datetime.now()} | {role} | {resource} | {action} | {result}\n")

def validate_request(request):
    if not isinstance(request, dict):
        return False
    required_fields = ["role", "resource", "action"]

    for field in required_fields:
        value = request.get(field)

        if not isinstance(value, str):
            return False

        if not value.strip():
            return False

    return True

def check_access(role, resource, action):
    
    allowed_resources = permissions.get(role, [])
    allowed_actions = actions.get(role, [])
    
    if resource not in allowed_resources:
        return "ACCESS DENIED"

    if action not in allowed_actions:
        return "ACCESS DENIED"
    
    return "ACCESS GRANTED"

requests_to_test = requests_from_file
granted_count = 0
denied_count = 0
invalid_count = 0
high_risk_count = 0
medium_risk_count = 0
flagged_requests = []

for request in requests_to_test:
    if not validate_request(request):
        invalid_count += 1
        medium_risk_count += 1

        if isinstance(request, dict):
            role = request.get("role")
            resource = request.get("resource")
            action = request.get("action")
        else:
            role = "UNKNOWN"
            resource = "UNKNOWN"
            action = "UNKNOWN"

        result = "INVALID REQUEST"

        flagged_requests.append({
            "request": request,
            "reason": "INVALID REQUEST FORMAT",
            "risk": "MEDIUM"
})

        print(request, "->", result)
        log_access(role, resource, action, result)
        continue

    role = request.get("role")
    resource = request.get("resource")
    action = request.get("action")

    result = check_access(role, resource, action)

    if result == "ACCESS GRANTED":
        granted_count += 1
    else:
        denied_count += 1
        high_risk_count += 1
        flagged_requests.append({
            "request": request,
            "reason": "UNAUTHORIZED ACCESS ATTEMPT",
            "risk": "HIGH"
        })

    print(role, resource, action, "->", result)
    log_access(role, resource, action, result)
    continue     
    role = request.get("role")
    resource = request.get("resource")
    action = request.get("action")

    result = check_access(role, resource, action)

    if result == "ACCESS GRANTED":
        granted_count += 1
    else:
        denied_count += 1

    print(role, resource, action, "->", result)
    log_access(role, resource, action, result)

if denied_count > 0 or invalid_count > 0:
    security_status = "REVIEW REQUIRED"
else:
    security_status = "NORMAL"

if denied_count > 0 or invalid_count > 0:
    security_status = "REVIEW REQUIRED"
else:
    security_status = "NORMAL"

risk_score = (high_risk_count * 2) + medium_risk_count

if risk_score >= 4:
    risk_level = "HIGH"
elif risk_score >= 2:
    risk_level = "MEDIUM"
else:
    risk_level = "LOW"

if risk_level == "HIGH":
    recommended_action = "IMMEDIATE REVIEW"
elif risk_level == "MEDIUM":
    recommended_action = "INVESTIGATE"
else:
    recommended_action = "CONTINUE MONITORING"

assert len(flagged_requests) == denied_count + invalid_count
print("FLAGGED COUNT TEST PASSED")

assert granted_count + denied_count + invalid_count == len(requests_to_test)
print("TOTAL REQUESTS TEST PASSED")

assert check_access("ai_agent", "customer_data", "delete") == "ACCESS DENIED"
print("AI AGENT SECURITY TEST PASSED")

assert check_access("ai_agent", "customer_data", "read") == "ACCESS GRANTED"
print("AUTHORIZED ACCESS TEST PASSED")

assert check_access("ai_agent", "payroll", "read") == "ACCESS DENIED"
print("PRIVILEGE ESCALATION TEST PASSED")

assert check_access("unknown_user", "customer_data", "read") == "ACCESS DENIED"
print("DEFAULT DENY TEST PASSED")

assert validate_request({"role": "ai_agent", "resource": "customer_data"}) == False
print("INPUT VALIDATION TEST PASSED")

assert validate_request({"role": "ai_agent", "resource": "customer_data", "action": "read"}) == True
print("VALID REQUEST TEST PASSED")

assert validate_request({"role": "", "resource": "customer_data", "action": "read"}) == False
print("EMPTY ROLE TEST PASSED")

assert validate_request({"role": 123, "resource": "customer_data", "action": "read"}) == False
print("INVALID DATA TYPE TEST PASSED")

assert validate_request({"role": "   ", "resource": "customer_data", "action": "read"}) == False
print("WHITESPACE TEST PASSED")

assert validate_request("hello") == False
print("MALFORMED REQUEST TEST PASSED")

security_report = {
"generated_at": datetime.now().isoformat(),
"recommended_action": recommended_action,
"risk_score": risk_score,
"risk_level": risk_level,
"high_risk": high_risk_count,
"medium_risk": medium_risk_count,
"flagged_requests": flagged_requests,
"access_granted": granted_count,
"access_denied": denied_count,
"invalid_requests": invalid_count,
"total_requests": len(requests_to_test),
"security_status": security_status,
"flagged_count": len(flagged_requests),
}

with open("security_report.json", "w") as report_file:
    json.dump(security_report, report_file, indent=4)
    
print("ACCESS GRANTED:", granted_count)
print("ACCESS DENIED:", denied_count)
print("INVALID REQUESTS:", invalid_count)
print("TOTAL REQUESTS:", len(requests_to_test))