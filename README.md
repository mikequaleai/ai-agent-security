# AI Agent Access Control & Security Monitoring System

## Project Overview

A Python-based security prototype designed to evaluate
AI agent access requests, enforce role-based permissions,
detect unauthorized actions, and generate automated
security reports.

This project demonstrates defensive security engineering,
input validation, risk assessment, audit logging,
and automated security testing.

## Key Security Features

- Role-Based Access Control (RBAC)
- Principle of Least Privilege
- Default-deny access policy
- Input and data type validation
- Malformed request handling
- Unauthorized access detection
- Security audit logging
- Automated risk scoring
- Automated JSON security reporting
- 12 automated security checks

## Technologies Used

- Python
- JSON (JavaScript Object Notation)
- Git version control
- Visual Studio Code
- Python datetime module
- Python assertion-based testing

## Security Principles

- Least privilege
- Default deny
- Fail-closed authorization
- Defensive programming
- Input validation
- Security event monitoring

## System Architecture

1. Receive simulated access requests from JSON.
2. Validate incoming request data.
3. Evaluate role-based access permissions.
4. Grant or deny access.
5. Record activity in the security audit log.
6. Classify flagged requests by risk level.
7. Calculate the overall security risk score.
8. Generate a structured JSON security report.

## Project Structure

- access_control.py - Core security engine
- access_rules.json - Role-based security policies
- access_requests.json - Simulated access requests
- access_log.txt - Generated security audit log
- security_report.json - Generated security report
- .gitignore - Excludes generated and local files
- README.md - Project documentation

## Getting Started

### Requirements

- Python 3
- Git (optional for version control)

No external Python packages are required.

### Run the Project

Open a terminal in the project directory and run:

```bash
python access_control.py
```

The system processes simulated access requests,
evaluates security permissions, and generates
an audit log and security report.

## Security Testing

The system includes 12 automated checks covering:

- Authorized access
- Unauthorized access
- Restricted resource access
- Unknown user roles
- Missing required fields
- Empty values
- Invalid data types
- Whitespace-only values
- Malformed requests
- Security report consistency

Additional end-to-end testing verified that malformed
requests are rejected and reported without crashing
the application.

## Current Limitations

- Uses simulated AI agent access requests.
- Does not authenticate users or agents.
- Uses local JSON files for security policies.
- Uses rule-based risk scoring.
- Does not integrate with live AI applications.

## Future Improvements

- User and AI agent authentication
- Real-time API integration
- Database-backed security policies
- Automated security alerts
- Advanced threat detection
- Cloud deployment using AWS
- Integration with live AI agents
- Expanded automated security testing

## Demonstration Results

| Security Metric | Result |
|---|---|
| Total access requests | 5 |
| Authorized requests | 2 |
| Denied requests | 2 |
| Invalid requests | 1 |
| Flagged requests | 3 |
| Security risk score | 5 |
| Overall risk level | HIGH |
| Automated checks passed | 12/12 |

These results demonstrate the system's ability
to enforce access policies, identify suspicious
activity, and generate structured security reports
using simulated access requests.