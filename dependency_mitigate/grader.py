# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
Deterministic final grader for Dependency Risk Mitigate.

Final score formula:
0.40 * security + 0.30 * stability + 0.15 * efficiency + 0.15 * strategy

All component scores are normalized to [0.0, 1.0].

Design goals:
- deterministic and reproducible
- no dependence on free-text strategy_summary
- mathematically defined strategy quality
- stronger variance between optimal, acceptable, and sloppy trajectories
"""

from typing import Any, Dict, List

from .rules import plan_ready


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _count_total_vulns(task: Dict[str, Any]) -> int:
    count = 0
    for package in task["packages"].values():
        count += len(package.get("vulnerabilities", []))
    return count


def _count_total_critical_vulns(task: Dict[str, Any]) -> int:
    count = 0
    for package in task["packages"].values():
        for vuln in package.get("vulnerabilities", []):
            if vuln["severity"] == "critical":
                count += 1
    return count


def _resolved_vuln_counts(state: Dict[str, Any]) -> tuple[int, int]:
    resolved_total = 0
    resolved_critical = 0

    for package in state["packages"].values():
        for vuln in package.get("vulnerabilities", []):
            if vuln.get("resolved", False):
                resolved_total += 1
                if vuln["severity"] == "critical":
                    resolved_critical += 1

    return resolved_total, resolved_critical


def _build_final_state_summary(task: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    resolved_total, resolved_critical = _resolved_vuln_counts(state)

    return {
        "task_id": task["task_id"],
        "release_id": state.get("release_id", ""),
        "regression_status": state.get("regression_status", "not_run"),
        "blocking_conflicts": list(state.get("blocking_conflicts", [])),
        "blocking_conflict_count": len(state.get("blocking_conflicts", [])),
        "unresolved_critical_count": state.get("unresolved_critical_count", 0),
        "resolved_total_vulnerabilities": resolved_total,
        "resolved_critical_vulnerabilities": resolved_critical,
        "finalized": state.get("finalized", False),
        "plan_ready": plan_ready(task, state),
    }


def grade_security(task: Dict[str, Any], state: Dict[str, Any]) -> float:
    """
    Security emphasizes correct risk reduction.

    Easy / medium:
    - critical vulnerabilities matter most
    - non-critical issues contribute smaller additional credit

    Hard task:
    - mitigation on http-core is acceptable under release pressure
    - template-engine fix still matters
    """
    total_vulns = _count_total_vulns(task)
    total_critical = _count_total_critical_vulns(task)
    resolved_total, resolved_critical = _resolved_vuln_counts(state)

    if task["task_id"] == "release_pressure_tradeoff":
        http_core_secured = state["mitigations"].get("http-core", False) or (
            state["packages"]["http-core"]["version"] == "5.0.0"
        )
        template_fixed = state["packages"]["template-engine"]["version"] == "1.4.1"

        if http_core_secured and template_fixed:
            return 1.0
        if http_core_secured and not template_fixed:
            return 0.75
        if not http_core_secured and template_fixed:
            return 0.25
        return 0.0

    if total_critical == 0:
        if total_vulns == 0:
            return 1.0
        return round(_clamp01(resolved_total / total_vulns), 4)

    critical_component = resolved_critical / total_critical
    noncritical_component = 0.0

    if total_vulns > total_critical:
        noncritical_component = (resolved_total - resolved_critical) / (total_vulns - total_critical)
        noncritical_component = _clamp01(noncritical_component)

    score = (0.90 * critical_component) + (0.10 * noncritical_component)
    return round(_clamp01(score), 4)


def grade_stability(task: Dict[str, Any], state: Dict[str, Any]) -> float:
    """
    Stability reflects release readiness:
    - regression checks must pass
    - blocking conflicts must be absent
    - unfinished / unready states lose credit
    """
    score = 1.0

    if state.get("regression_status") != "passed":
        score -= 0.55

    conflict_count = len(state.get("blocking_conflicts", []))
    if conflict_count > 0:
        score -= min(0.45, 0.20 * conflict_count)

    if not plan_ready(task, state):
        score -= 0.15

    if not state.get("finalized", False):
        score -= 0.05

    return round(_clamp01(score), 4)


def grade_efficiency(task: Dict[str, Any], state: Dict[str, Any]) -> float:
    """
    Efficiency rewards compact successful plans and penalizes unnecessary extra steps
    more sharply than a weak linear decay.
    """
    used_steps = int(state.get("step_count", 0))
    budget = int(task.get("step_budget", task.get("max_steps", 1)))
    max_steps = int(task.get("max_steps", budget))

    if budget <= 0:
        return 1.0

    if used_steps <= budget:
        return 1.0

    over = used_steps - budget

    if over == 1:
        return 0.80
    if over == 2:
        return 0.55
    if over == 3:
        return 0.30

    if used_steps >= max_steps:
        return 0.0

    return 0.10


def grade_strategy(task: Dict[str, Any], state: Dict[str, Any]) -> float:
    """
    Strategy is defined mathematically from the action trace only.

    It rewards:
    - inspection before risky changes
    - running regression checks before finalize
    - minimal redundancy
    - task-appropriate decisions

    It penalizes:
    - repeated inspections
    - repeated checks
    - finalize without prior checks
    - extra actions after plan was effectively ready
    - unnecessary rollback
    """
    trace: List[str] = list(state.get("action_trace", []))
    if not trace:
        return 0.0

    score = 1.0

    inspect_actions = [
        item for item in trace
        if item.startswith("inspect_package:") or item.startswith("inspect_vulnerability:")
    ]
    upgrade_actions = [item for item in trace if item.startswith("upgrade_package:")]
    mitigation_actions = [item for item in trace if item.startswith("apply_temporary_mitigation:")]
    check_actions = [item for item in trace if item == "run_regression_checks"]
    finalize_actions = [item for item in trace if item == "finalize_plan"]
    rollback_actions = [item for item in trace if item == "rollback_last_change"]

    repeated_adjacent = 0
    for i in range(1, len(trace)):
        if trace[i] == trace[i - 1]:
            repeated_adjacent += 1
    score -= 0.10 * repeated_adjacent

    if len(inspect_actions) > 2:
        score -= 0.08 * (len(inspect_actions) - 2)

    if len(check_actions) > 1:
        score -= 0.10 * (len(check_actions) - 1)

    if finalize_actions:
        finalize_index = max(i for i, item in enumerate(trace) if item == "finalize_plan")
        checks_before_finalize = any(
            i < finalize_index and item == "run_regression_checks"
            for i, item in enumerate(trace)
        )
        if not checks_before_finalize:
            score -= 0.35
    else:
        score -= 0.10

    if len(rollback_actions) == 1:
        score -= 0.05
    elif len(rollback_actions) > 1:
        score -= 0.15 + 0.05 * (len(rollback_actions) - 2)

    risky_actions_present = bool(upgrade_actions or mitigation_actions)
    if risky_actions_present and len(inspect_actions) == 0:
        score -= 0.25

    if task["task_id"] == "safe_security_patch":
        optimal_trace = [
            "inspect_package:auth-lib",
            "inspect_vulnerability:CVE-SIM-001",
            "upgrade_package:auth-lib:1.2.1",
            "run_regression_checks",
            "finalize_plan",
        ]
        if trace == optimal_trace:
            score = min(1.0, score + 0.10)

        if "apply_temporary_mitigation:auth-lib" in trace:
            score -= 0.20

    elif task["task_id"] == "breaking_upgrade_dilemma":
        coordinated_fix = (
            "upgrade_package:net-http:3.0.0" in trace
            and "upgrade_package:api-adapter:2.0.0" in trace
        )
        mitigated = "apply_temporary_mitigation:net-http" in trace

        if coordinated_fix:
            score = min(1.0, score + 0.08)
        elif mitigated:
            score -= 0.05
        else:
            score -= 0.20

    elif task["task_id"] == "release_pressure_tradeoff":
        pragmatic_choice = "apply_temporary_mitigation:http-core" in trace
        risky_upgrade = "upgrade_package:http-core:5.0.0" in trace
        template_fixed = "upgrade_package:template-engine:1.4.1" in trace

        if pragmatic_choice and template_fixed:
            score = min(1.0, score + 0.08)
        elif risky_upgrade and template_fixed:
            score -= 0.08
        elif not template_fixed:
            score -= 0.20

    return round(_clamp01(score), 4)


def _apply_score_caps(
    task: Dict[str, Any],
    state: Dict[str, Any],
    base_score: float,
) -> float:
    """
    Apply deterministic score caps for clearly suboptimal or unsafe completion.
    """
    capped = base_score
    trace: List[str] = list(state.get("action_trace", []))

    if state.get("regression_status") != "passed":
        capped = min(capped, 0.55)

    if len(state.get("blocking_conflicts", [])) > 0:
        capped = min(capped, 0.45)

    if not plan_ready(task, state):
        capped = min(capped, 0.65)

    if "finalize_plan" in trace and "run_regression_checks" not in trace:
        capped = min(capped, 0.60)

    budget = int(task.get("step_budget", task.get("max_steps", 1)))
    used_steps = int(state.get("step_count", 0))
    if used_steps > budget + 2:
        capped = min(capped, 0.70)

    return round(_clamp01(capped), 4)


def grade_episode(task: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Grade a completed episode deterministically using:
    - final state
    - steps used
    - action trace
    """
    steps_used = int(state.get("step_count", 0))
    action_trace = list(state.get("action_trace", []))
    final_state_summary = _build_final_state_summary(task, state)

    security = grade_security(task, state)
    stability = grade_stability(task, state)
    efficiency = grade_efficiency(task, state)
    strategy = grade_strategy(task, state)

    final_score = (
        0.40 * security
        + 0.30 * stability
        + 0.15 * efficiency
        + 0.15 * strategy
    )
    final_score = _apply_score_caps(task, state, final_score)
    final_score = round(_clamp01(final_score), 4)

    success = plan_ready(task, state)

    return {
        "security": round(security, 4),
        "stability": round(stability, 4),
        "efficiency": round(efficiency, 4),
        "strategy": round(strategy, 4),
        "final_score": final_score,
        "success": success,
        "steps_used": steps_used,
        "action_trace": action_trace,
        "final_state_summary": final_state_summary,
    }