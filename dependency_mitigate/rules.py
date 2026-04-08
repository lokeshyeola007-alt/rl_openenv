"""
Deterministic rules engine for Dependency Risk Mitigate.

This file contains ONLY state-transition helpers and derived-state utilities.
No grading logic belongs here.
"""

from copy import deepcopy
from typing import Any, Dict, List, Tuple


def clone_task_packages(task_packages: Dict[str, Any]) -> Dict[str, Any]:
    """
    Deep-copy task package definitions so every environment session is isolated.
    """
    packages = deepcopy(task_packages)

    for package in packages.values():
        for vuln in package.get("vulnerabilities", []):
            vuln["resolved"] = False

    return packages


def unresolved_critical_count(state: Dict[str, Any]) -> int:
    count = 0
    for package in state["packages"].values():
        for vuln in package.get("vulnerabilities", []):
            if vuln["severity"] == "critical" and not vuln.get("resolved", False):
                count += 1
    return count


def unresolved_vulnerabilities(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for package_name, package in state["packages"].items():
        for vuln in package.get("vulnerabilities", []):
            if not vuln.get("resolved", False):
                items.append(
                    {
                        "package_name": package_name,
                        "id": vuln["id"],
                        "severity": vuln["severity"],
                        "title": vuln["title"],
                        "description": vuln["description"],
                    }
                )
    return items


def refresh_vulnerability_resolution(state: Dict[str, Any]) -> None:
    """
    Update resolved flags based on current installed versions.

    A vulnerability is resolved when the current version is listed among the
    vulnerability's fix_versions.
    """
    for package in state["packages"].values():
        current_version = package["version"]
        for vuln in package.get("vulnerabilities", []):
            vuln["resolved"] = current_version in vuln.get("fix_versions", [])


def recompute_blocking_conflicts(state: Dict[str, Any]) -> List[str]:
    """
    Recompute compatibility conflicts from package compatibility rules.

    Rules supported:
    1. compatible_with[dependency_name] = [allowed_versions]
    2. compatible_with[dependency_name] = {self_version: [allowed_versions]}
    """
    conflicts: List[str] = []

    for package_name, package in state["packages"].items():
        package_version = package["version"]
        compatibility_map = package.get("compatible_with", {})

        for dependency_name in package.get("dependencies", []):
            dependency = state["packages"][dependency_name]
            dependency_version = dependency["version"]

            raw_rule = compatibility_map.get(dependency_name)
            allowed_versions: List[str] = []

            if isinstance(raw_rule, list):
                allowed_versions = raw_rule
            elif isinstance(raw_rule, dict):
                allowed_versions = raw_rule.get(package_version, [])

            if allowed_versions and dependency_version not in allowed_versions:
                conflicts.append(
                    f"{package_name} {package_version} is incompatible with "
                    f"{dependency_name} {dependency_version}"
                )

    deduped: List[str] = []
    seen = set()
    for item in conflicts:
        if item not in seen:
            deduped.append(item)
            seen.add(item)
    return deduped


def refresh_derived_state(state: Dict[str, Any]) -> None:
    refresh_vulnerability_resolution(state)
    state["blocking_conflicts"] = recompute_blocking_conflicts(state)
    state["unresolved_critical_count"] = unresolved_critical_count(state)


def get_visible_packages(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    visible: List[Dict[str, Any]] = []

    for package_name, package in state["packages"].items():
        vulnerable = any(not v.get("resolved", False) for v in package.get("vulnerabilities", []))
        visible.append(
            {
                "name": package_name,
                "version": package["version"],
                "status": "vulnerable" if vulnerable else "ok",
                "dependencies": package.get("dependencies", []),
                "available_versions": (
                    package.get("available_versions", [])
                    if state["inspected_packages"].get(package_name, False)
                    else []
                ),
                "inspected": state["inspected_packages"].get(package_name, False),
            }
        )

    return visible


def get_active_alerts(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []

    for package_name, package in state["packages"].items():
        for vuln in package.get("vulnerabilities", []):
            if vuln.get("resolved", False):
                continue

            inspected = state["inspected_vulnerabilities"].get(vuln["id"], False)
            alerts.append(
                {
                    "package_name": package_name,
                    "id": vuln["id"],
                    "severity": vuln["severity"],
                    "title": vuln["title"],
                    "description": vuln["description"] if inspected else "inspect required",
                    "fix_versions": vuln.get("fix_versions", []) if inspected else [],
                    "mitigation_available": package.get("temporary_mitigation_available", False),
                }
            )

    return alerts


def build_action_trace_entry(
    action_type: str,
    package_name: str | None = None,
    target_version: str | None = None,
    vulnerability_id: str | None = None,
) -> str:
    if action_type == "inspect_package" and package_name:
        return f"inspect_package:{package_name}"
    if action_type == "inspect_vulnerability" and vulnerability_id:
        return f"inspect_vulnerability:{vulnerability_id}"
    if action_type == "upgrade_package" and package_name and target_version:
        return f"upgrade_package:{package_name}:{target_version}"
    if action_type == "apply_temporary_mitigation" and package_name:
        return f"apply_temporary_mitigation:{package_name}"
    return action_type


def snapshot_for_rollback(state: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "packages": deepcopy(state["packages"]),
        "mitigations": deepcopy(state["mitigations"]),
        "blocking_conflicts": deepcopy(state["blocking_conflicts"]),
        "regression_status": state["regression_status"],
        "unresolved_critical_count": state["unresolved_critical_count"],
    }


def restore_snapshot(state: Dict[str, Any], snapshot: Dict[str, Any]) -> None:
    state["packages"] = deepcopy(snapshot["packages"])
    state["mitigations"] = deepcopy(snapshot["mitigations"])
    state["blocking_conflicts"] = deepcopy(snapshot["blocking_conflicts"])
    state["regression_status"] = snapshot["regression_status"]
    state["unresolved_critical_count"] = snapshot["unresolved_critical_count"]


def apply_upgrade(
    state: Dict[str, Any],
    package_name: str,
    target_version: str,
) -> Tuple[Dict[str, Any], str, str | None]:
    new_state = deepcopy(state)

    if package_name not in new_state["packages"]:
        return new_state, f"Unknown package: {package_name}", "Unknown package"

    package = new_state["packages"][package_name]
    if target_version not in package.get("available_versions", []):
        return (
            new_state,
            f"Version {target_version} is not available for {package_name}",
            "Invalid target version",
        )

    if package["version"] == target_version:
        return (
            new_state,
            f"{package_name} is already at version {target_version}",
            "No-op upgrade",
        )

    new_state["rollback_stack"].append(snapshot_for_rollback(new_state))
    package["version"] = target_version
    new_state["regression_status"] = "not_run"

    refresh_derived_state(new_state)

    if new_state["blocking_conflicts"]:
        return (
            new_state,
            f"Upgraded {package_name} to {target_version}, but blocking conflicts remain",
            None,
        )

    return new_state, f"Upgraded {package_name} to {target_version}", None


def apply_temporary_mitigation(
    state: Dict[str, Any],
    package_name: str,
) -> Tuple[Dict[str, Any], str, str | None]:
    new_state = deepcopy(state)

    if package_name not in new_state["packages"]:
        return new_state, f"Unknown package: {package_name}", "Unknown package"

    package = new_state["packages"][package_name]
    if not package.get("temporary_mitigation_available", False):
        return (
            new_state,
            f"No temporary mitigation available for {package_name}",
            "Mitigation unavailable",
        )

    if new_state["mitigations"].get(package_name, False):
        return (
            new_state,
            f"Mitigation already active for {package_name}",
            "Mitigation already applied",
        )

    new_state["rollback_stack"].append(snapshot_for_rollback(new_state))
    new_state["mitigations"][package_name] = True
    new_state["regression_status"] = "not_run"
    refresh_derived_state(new_state)

    return new_state, f"Temporary mitigation applied for {package_name}", None


def run_regression_checks(state: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
    new_state = deepcopy(state)
    refresh_derived_state(new_state)

    if new_state["blocking_conflicts"]:
        new_state["regression_status"] = "failed"
        return new_state, "Regression checks failed because compatibility conflicts are present"

    new_state["regression_status"] = "passed"
    return new_state, "Regression checks passed"


def rollback_last_change(state: Dict[str, Any]) -> Tuple[Dict[str, Any], str, str | None]:
    new_state = deepcopy(state)

    if not new_state["rollback_stack"]:
        return new_state, "No previous change available to roll back", "Rollback unavailable"

    snapshot = new_state["rollback_stack"].pop()
    restore_snapshot(new_state, snapshot)
    refresh_derived_state(new_state)

    return new_state, "Rolled back the most recent change", None


def plan_ready(task: Dict[str, Any], state: Dict[str, Any]) -> bool:
    """
    Determines whether the current state is safe enough to finalize.

    Rules:
    - regression checks must have passed
    - no blocking conflicts
    - for easy/medium tasks, no unresolved critical vulnerability should remain
    - for hard task, mitigation on http-core is acceptable under release pressure
    """
    if state["regression_status"] != "passed":
        return False

    if state["blocking_conflicts"]:
        return False

    if task["task_id"] == "release_pressure_tradeoff":
        http_core_ok = state["mitigations"].get("http-core", False) or (
            state["packages"]["http-core"]["version"] == "5.0.0"
            and not state["blocking_conflicts"]
        )
        template_ok = state["packages"]["template-engine"]["version"] == "1.4.1"
        return http_core_ok and template_ok

    return state["unresolved_critical_count"] == 0