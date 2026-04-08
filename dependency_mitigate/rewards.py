# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
Dense reward helpers for Dependency Risk Mitigate.

Design goals:
- deterministic
- trajectory-level signal, not just terminal reward
- easy to audit
- aligned with judging requirements for meaningful partial progress
  and penalties for clearly undesirable behavior
"""

from typing import Any, Dict, Set

from .rules import plan_ready


def _current_unresolved_ids(state: Dict[str, Any]) -> Set[str]:
    ids: Set[str] = set()
    for package in state["packages"].values():
        for vuln in package.get("vulnerabilities", []):
            if not vuln.get("resolved", False):
                ids.add(vuln["id"])
    return ids


def _current_unresolved_critical_ids(state: Dict[str, Any]) -> Set[str]:
    ids: Set[str] = set()
    for package in state["packages"].values():
        for vuln in package.get("vulnerabilities", []):
            if vuln["severity"] == "critical" and not vuln.get("resolved", False):
                ids.add(vuln["id"])
    return ids


def _same_trace_repeated(state: Dict[str, Any]) -> bool:
    trace = state.get("action_trace", [])
    return len(trace) >= 2 and trace[-1] == trace[-2]


def _count_conflicts(state: Dict[str, Any]) -> int:
    return len(state.get("blocking_conflicts", []))


def compute_step_reward(
    *,
    task: Dict[str, Any],
    previous_state: Dict[str, Any],
    current_state: Dict[str, Any],
    action_type: str,
    action_trace_entry: str,
    last_action_error: str | None,
    done: bool,
) -> float:
    """
    Compute dense per-step reward.

    Principles:
    - reward partial progress
    - penalize invalid, redundant, or wasteful behavior
    - keep shaping useful but not dominant
    - preserve deterministic, bounded outputs

    This reward is shaping only. Official benchmark quality should still
    be decided by the final deterministic grader.
    """
    reward = 0.0

    prev_unresolved = _current_unresolved_ids(previous_state)
    curr_unresolved = _current_unresolved_ids(current_state)

    prev_unresolved_critical = _current_unresolved_critical_ids(previous_state)
    curr_unresolved_critical = _current_unresolved_critical_ids(current_state)

    prev_conflicts = _count_conflicts(previous_state)
    curr_conflicts = _count_conflicts(current_state)

    prev_ready = plan_ready(task, previous_state)
    curr_ready = plan_ready(task, current_state)

    prev_regression = previous_state.get("regression_status", "not_run")
    curr_regression = current_state.get("regression_status", "not_run")

    # Mild per-step pressure to discourage wandering.
    reward -= 0.01

    # Invalid / failed action penalty.
    if last_action_error is not None:
        reward -= 0.12

    # Repeated identical action penalty.
    if _same_trace_repeated(current_state):
        reward -= 0.10

    # Useful first-time inspection only.
    if action_type in {"inspect_package", "inspect_vulnerability"} and last_action_error is None:
        if not _same_trace_repeated(current_state):
            reward += 0.05
        else:
            reward -= 0.03

    # Upgrade / mitigation should get modest shaping credit, not dominate score.
    if action_type in {"upgrade_package", "apply_temporary_mitigation"} and last_action_error is None:
        reward += 0.07

    # Reward actual vulnerability resolution.
    resolved_critical_count = len(prev_unresolved_critical - curr_unresolved_critical)
    resolved_total_count = len(prev_unresolved - curr_unresolved)
    resolved_noncritical_count = max(0, resolved_total_count - resolved_critical_count)

    reward += 0.12 * resolved_critical_count
    reward += 0.04 * resolved_noncritical_count

    # Penalize creating conflicts strongly.
    if curr_conflicts > prev_conflicts:
        reward -= 0.18 * (curr_conflicts - prev_conflicts)

    # Small credit for removing conflicts.
    if curr_conflicts < prev_conflicts:
        reward += 0.08 * (prev_conflicts - curr_conflicts)

    # Regression checks.
    if action_type == "run_regression_checks":
        if prev_regression != "passed" and curr_regression == "passed":
            reward += 0.10
        elif curr_regression == "failed":
            reward -= 0.10
        elif prev_regression == curr_regression:
            reward -= 0.06

    # Checking plan should not be farmable.
    if action_type == "check_plan":
        if curr_ready and not prev_ready:
            reward += 0.03
        else:
            reward -= 0.03

    # Finalization.
    if action_type == "finalize_plan":
        if curr_ready:
            reward += 0.12
        else:
            reward -= 0.25

    # Penalize unnecessary actions after plan is already ready.
    if prev_ready and not done and action_type != "finalize_plan":
        reward -= 0.08

    # Penalize no-progress actions.
    made_security_progress = resolved_total_count > 0
    made_conflict_progress = curr_conflicts < prev_conflicts
    made_readiness_progress = (not prev_ready) and curr_ready
    made_regression_progress = prev_regression != "passed" and curr_regression == "passed"

    if action_type not in {"inspect_package", "inspect_vulnerability"}:
        if not (
            made_security_progress
            or made_conflict_progress
            or made_readiness_progress
            or made_regression_progress
        ):
            reward -= 0.04

    # Hard-task special case: mitigation is acceptable but should not dominate reward.
    if task["task_id"] == "release_pressure_tradeoff":
        if action_type == "apply_temporary_mitigation" and last_action_error is None:
            reward += 0.02

    # Keep shaping stable and bounded.
    reward = max(min(reward, 0.25), -0.35)
    return round(reward, 4)