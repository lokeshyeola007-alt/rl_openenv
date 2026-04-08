"""
Static hand-authored tasks for Dependency Risk Mitigate.

Why static tasks:
- deterministic
- validator-safe
- easy to test repeatedly
- aligned with the competition requirement for 3 reproducible graded tasks
"""

from typing import Dict, List

TASK_ORDER: List[str] = [
    "safe_security_patch",
    "breaking_upgrade_dilemma",
    "release_pressure_tradeoff",
]

TASKS: Dict[str, dict] = {
    "safe_security_patch": {
        "task_id": "safe_security_patch",
        "difficulty": "easy",
        "release_id": "payments-service-v2.3",
        "days_until_release": 3,
        "service_criticality": "high",
        "max_steps": 5,
        "step_budget": 5,
        "packages": {
            "auth-lib": {
                "version": "1.2.0",
                "available_versions": ["1.2.0", "1.2.1"],
                "dependencies": [],
                "temporary_mitigation_available": False,
                "compatible_with": {},
                "vulnerabilities": [
                    {
                        "id": "CVE-SIM-001",
                        "severity": "critical",
                        "title": "Authentication parser bypass",
                        "description": (
                            "Malformed token sequences can bypass authentication "
                            "checks in auth-lib 1.2.0."
                        ),
                        "fix_versions": ["1.2.1"],
                    }
                ],
            },
            "api-gateway": {
                "version": "3.4.0",
                "available_versions": ["3.4.0"],
                "dependencies": ["auth-lib"],
                "temporary_mitigation_available": False,
                "compatible_with": {
                    "auth-lib": ["1.2.0", "1.2.1"],
                },
                "vulnerabilities": [],
            },
        },
    },
    "breaking_upgrade_dilemma": {
        "task_id": "breaking_upgrade_dilemma",
        "difficulty": "medium",
        "release_id": "identity-service-v5.1",
        "days_until_release": 4,
        "service_criticality": "high",
        "max_steps": 7,
        "step_budget": 7,
        "packages": {
            "net-http": {
                "version": "2.4.0",
                "available_versions": ["2.4.0", "3.0.0"],
                "dependencies": [],
                "temporary_mitigation_available": True,
                "compatible_with": {},
                "vulnerabilities": [
                    {
                        "id": "CVE-SIM-002",
                        "severity": "critical",
                        "title": "Header normalization flaw",
                        "description": (
                            "Malformed upstream headers may enable privilege escalation "
                            "unless net-http is upgraded."
                        ),
                        "fix_versions": ["3.0.0"],
                    }
                ],
            },
            "api-adapter": {
                "version": "1.5.0",
                "available_versions": ["1.5.0", "2.0.0"],
                "dependencies": ["net-http"],
                "temporary_mitigation_available": False,
                "compatible_with": {
                    "net-http": {
                        "1.5.0": ["2.4.0"],
                        "2.0.0": ["3.0.0"],
                    }
                },
                "vulnerabilities": [],
            },
            "billing-core": {
                "version": "5.0.0",
                "available_versions": ["5.0.0"],
                "dependencies": ["api-adapter"],
                "temporary_mitigation_available": False,
                "compatible_with": {
                    "api-adapter": ["1.5.0", "2.0.0"],
                },
                "vulnerabilities": [],
            },
        },
    },
    "release_pressure_tradeoff": {
        "task_id": "release_pressure_tradeoff",
        "difficulty": "hard",
        "release_id": "checkout-service-v9.0",
        "days_until_release": 1,
        "service_criticality": "high",
        "max_steps": 8,
        "step_budget": 8,
        "packages": {
            "http-core": {
                "version": "2.1.0",
                "available_versions": ["2.1.0", "5.0.0"],
                "dependencies": [],
                "temporary_mitigation_available": True,
                "compatible_with": {},
                "vulnerabilities": [
                    {
                        "id": "CVE-SIM-003",
                        "severity": "critical",
                        "title": "Request smuggling exposure",
                        "description": (
                            "Rare parser behavior can enable request smuggling in "
                            "http-core 2.1.0."
                        ),
                        "fix_versions": ["5.0.0"],
                    }
                ],
            },
            "checkout-orchestrator": {
                "version": "7.8.2",
                "available_versions": ["7.8.2"],
                "dependencies": ["http-core"],
                "temporary_mitigation_available": False,
                "compatible_with": {
                    "http-core": ["2.1.0"],
                },
                "vulnerabilities": [],
            },
            "template-engine": {
                "version": "1.4.0",
                "available_versions": ["1.4.0", "1.4.1"],
                "dependencies": [],
                "temporary_mitigation_available": False,
                "compatible_with": {},
                "vulnerabilities": [
                    {
                        "id": "CVE-SIM-004",
                        "severity": "medium",
                        "title": "Unsafe template expansion",
                        "description": (
                            "Template-engine 1.4.0 contains a medium-risk unsafe "
                            "template expansion bug."
                        ),
                        "fix_versions": ["1.4.1"],
                    }
                ],
            },
        },
    },
}