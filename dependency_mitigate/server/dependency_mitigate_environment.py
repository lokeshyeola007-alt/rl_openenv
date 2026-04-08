# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
Dependency Risk Mitigate Environment Implementation.

Deterministic release-engineering simulator with:
- 3 static tasks
- typed actions / observations / state
- dense rewards
- deterministic final grading
"""

from copy import deepcopy
from uuid import uuid4

from openenv.core.env_server.interfaces import Environment
from openenv.core.env_server.types import State as OpenEnvState

try:
    from ..grader import grade_episode
    from ..models import (
        DependencyRiskMitigateAction,
        DependencyRiskMitigateObservation,
        DependencyRiskMitigateState,
    )
    from ..rewards import compute_step_reward
    from ..rules import (
        apply_temporary_mitigation,
        apply_upgrade,
        build_action_trace_entry,
        clone_task_packages,
        get_active_alerts,
        get_visible_packages,
        plan_ready,
        refresh_derived_state,
        rollback_last_change,
        run_regression_checks,
    )
    from ..tasks import TASK_ORDER, TASKS
except ImportError:
    from grader import grade_episode
    from models import (
        DependencyRiskMitigateAction,
        DependencyRiskMitigateObservation,
        DependencyRiskMitigateState,
    )
    from rewards import compute_step_reward
    from rules import (
        apply_temporary_mitigation,
        apply_upgrade,
        build_action_trace_entry,
        clone_task_packages,
        get_active_alerts,
        get_visible_packages,
        plan_ready,
        refresh_derived_state,
        rollback_last_change,
        run_regression_checks,
    )
    from tasks import TASK_ORDER, TASKS


class DependencyRiskMitigateEnvironment(Environment):
    """
    Deterministic release-risk environment for OpenEnv.
    """

    SUPPORTS_CONCURRENT_SESSIONS: bool = True

    def __init__(self):
        self._state = OpenEnvState(episode_id=str(uuid4()), step_count=0)
        self._public_state = DependencyRiskMitigateState()
        self._task_cursor = -1
        self._task = None
        self._env_state: dict = {}
        self._reset_count = 0

    def _next_task(self) -> dict:
        self._task_cursor = (self._task_cursor + 1) % len(TASK_ORDER)
        task_id = TASK_ORDER[self._task_cursor]
        return deepcopy(TASKS[task_id])

    def _initialize_env_state(self, task: dict) -> dict:
        env_state = {
            "task_id": task["task_id"],
            "difficulty": task["difficulty"],
            "release_id": task["release_id"],
            "days_until_release": task["days_until_release"],
            "service_criticality": task["service_criticality"],
            "max_steps": task["max_steps"],
            "remaining_steps": task["step_budget"],
            "step_count": 0,
            "packages": clone_task_packages(task["packages"]),
            "inspected_packages": {},
            "inspected_vulnerabilities": {},
            "mitigations": {},
            "blocking_conflicts": [],
            "unresolved_critical_count": 0,
            "regression_status": "not_run",
            "rollback_stack": [],
            "last_action_result": "Episode started",
            "last_action_error": None,
            "action_trace": [],
            "finalized": False,
            "final_score": 0.0,
            "success": False,
            "grading_breakdown": {},
        }
        refresh_derived_state(env_state)
        return env_state

    def _available_actions(self) -> list[str]:
        return [
            "inspect_package",
            "inspect_vulnerability",
            "upgrade_package",
            "apply_temporary_mitigation",
            "run_regression_checks",
            "rollback_last_change",
            "check_plan",
            "finalize_plan",
        ]

    def _to_observation(
        self,
        *,
        reward: float = 0.0,
        done: bool = False,
    ) -> DependencyRiskMitigateObservation:
        return DependencyRiskMitigateObservation(
            task_id=self._env_state["task_id"],
            difficulty=self._env_state["difficulty"],
            release_id=self._env_state["release_id"],
            days_until_release=self._env_state["days_until_release"],
            service_criticality=self._env_state["service_criticality"],
            steps_remaining=self._env_state["remaining_steps"],
            packages=get_visible_packages(self._env_state),
            active_alerts=get_active_alerts(self._env_state),
            regression_status=self._env_state["regression_status"],
            mitigation_status=deepcopy(self._env_state["mitigations"]),
            unresolved_critical_count=self._env_state["unresolved_critical_count"],
            blocking_conflicts=deepcopy(self._env_state["blocking_conflicts"]),
            plan_ready=plan_ready(self._task, self._env_state),
            last_action_result=self._env_state["last_action_result"],
            last_action_error=self._env_state["last_action_error"],
            available_actions=self._available_actions(),
            reward=reward,
            done=done,
            metadata={
                "episode_id": self._state.episode_id,
                "step": self._state.step_count,
                "score": self._env_state.get("final_score", 0.0),
                "final_score": self._env_state.get("final_score", 0.0),
                "success": self._env_state.get("success", False),
                "grading_breakdown": deepcopy(self._env_state.get("grading_breakdown", {})),
            },
        )

    def _sync_public_state(self) -> None:
        self._public_state = DependencyRiskMitigateState(
            task_id=self._env_state.get("task_id", ""),
            difficulty=self._env_state.get("difficulty", ""),
            release_id=self._env_state.get("release_id", ""),
            finalized=self._env_state.get("finalized", False),
            unresolved_critical_count=self._env_state.get("unresolved_critical_count", 0),
            regression_status=self._env_state.get("regression_status", "not_run"),
            blocking_conflicts=deepcopy(self._env_state.get("blocking_conflicts", [])),
            final_score=float(self._env_state.get("final_score", 0.0)),
            action_trace=deepcopy(self._env_state.get("action_trace", [])),
            episode_id=self._state.episode_id,
            step_count=self._env_state.get("step_count", self._state.step_count),
        )

    def reset(self) -> DependencyRiskMitigateObservation:
        self._state = OpenEnvState(episode_id=str(uuid4()), step_count=0)
        self._reset_count += 1

        self._task = self._next_task()
        self._env_state = self._initialize_env_state(self._task)
        self._sync_public_state()

        return self._to_observation(reward=0.0, done=False)

    def _handle_inspect_package(self, action: DependencyRiskMitigateAction) -> None:
        package_name = action.package_name

        if not package_name:
            self._env_state["last_action_error"] = "package_name is required"
            self._env_state["last_action_result"] = "inspect_package failed"
            return

        if package_name not in self._env_state["packages"]:
            self._env_state["last_action_error"] = f"Unknown package: {package_name}"
            self._env_state["last_action_result"] = "inspect_package failed"
            return

        self._env_state["inspected_packages"][package_name] = True
        self._env_state["last_action_error"] = None
        self._env_state["last_action_result"] = f"Inspected package {package_name}"

    def _handle_inspect_vulnerability(self, action: DependencyRiskMitigateAction) -> None:
        vulnerability_id = action.vulnerability_id

        if not vulnerability_id:
            self._env_state["last_action_error"] = "vulnerability_id is required"
            self._env_state["last_action_result"] = "inspect_vulnerability failed"
            return

        found = False
        for package in self._env_state["packages"].values():
            for vuln in package.get("vulnerabilities", []):
                if vuln["id"] == vulnerability_id:
                    self._env_state["inspected_vulnerabilities"][vulnerability_id] = True
                    found = True
                    break
            if found:
                break

        if not found:
            self._env_state["last_action_error"] = f"Unknown vulnerability: {vulnerability_id}"
            self._env_state["last_action_result"] = "inspect_vulnerability failed"
            return

        self._env_state["last_action_error"] = None
        self._env_state["last_action_result"] = f"Inspected vulnerability {vulnerability_id}"

    def _handle_upgrade_package(self, action: DependencyRiskMitigateAction) -> None:
        package_name = action.package_name
        target_version = action.target_version

        if not package_name or not target_version:
            self._env_state["last_action_error"] = "package_name and target_version are required"
            self._env_state["last_action_result"] = "upgrade_package failed"
            return

        new_state, result, error = apply_upgrade(
            self._env_state,
            package_name=package_name,
            target_version=target_version,
        )
        self._env_state = new_state
        self._env_state["last_action_result"] = result
        self._env_state["last_action_error"] = error

    def _handle_apply_temporary_mitigation(self, action: DependencyRiskMitigateAction) -> None:
        package_name = action.package_name

        if not package_name:
            self._env_state["last_action_error"] = "package_name is required"
            self._env_state["last_action_result"] = "apply_temporary_mitigation failed"
            return

        new_state, result, error = apply_temporary_mitigation(
            self._env_state,
            package_name=package_name,
        )
        self._env_state = new_state
        self._env_state["last_action_result"] = result
        self._env_state["last_action_error"] = error

    def _handle_run_regression_checks(self) -> None:
        new_state, result = run_regression_checks(self._env_state)
        self._env_state = new_state
        self._env_state["last_action_result"] = result
        self._env_state["last_action_error"] = None

    def _handle_rollback_last_change(self) -> None:
        new_state, result, error = rollback_last_change(self._env_state)
        self._env_state = new_state
        self._env_state["last_action_result"] = result
        self._env_state["last_action_error"] = error

    def _handle_check_plan(self) -> None:
        ready = plan_ready(self._task, self._env_state)
        self._env_state["last_action_error"] = None
        if ready:
            self._env_state["last_action_result"] = "Plan is ready to finalize"
        else:
            self._env_state["last_action_result"] = "Plan is not ready to finalize"

    def _handle_finalize_plan(self) -> None:
        self._env_state["last_action_error"] = None
        if plan_ready(self._task, self._env_state):
            self._env_state["last_action_result"] = "Plan finalized successfully"
        else:
            self._env_state["last_action_result"] = "Plan finalized in an unsafe state"
        self._env_state["finalized"] = True

    def step(self, action: DependencyRiskMitigateAction) -> DependencyRiskMitigateObservation:  # type: ignore[override]
        if not self._env_state:
            return self.reset()

        if self._env_state["finalized"]:
            self._sync_public_state()
            return self._to_observation(reward=0.0, done=True)

        previous_state = deepcopy(self._env_state)

        self._state.step_count += 1
        self._env_state["step_count"] = self._state.step_count
        self._env_state["remaining_steps"] = max(0, self._env_state["remaining_steps"] - 1)

        action_type = action.action_type
        action_trace_entry = build_action_trace_entry(
            action_type=action_type,
            package_name=action.package_name,
            target_version=action.target_version,
            vulnerability_id=action.vulnerability_id,
        )
        self._env_state["action_trace"].append(action_trace_entry)

        if action_type == "inspect_package":
            self._handle_inspect_package(action)
        elif action_type == "inspect_vulnerability":
            self._handle_inspect_vulnerability(action)
        elif action_type == "upgrade_package":
            self._handle_upgrade_package(action)
        elif action_type == "apply_temporary_mitigation":
            self._handle_apply_temporary_mitigation(action)
        elif action_type == "run_regression_checks":
            self._handle_run_regression_checks()
        elif action_type == "rollback_last_change":
            self._handle_rollback_last_change()
        elif action_type == "check_plan":
            self._handle_check_plan()
        elif action_type == "finalize_plan":
            self._handle_finalize_plan()
        else:
            self._env_state["last_action_error"] = f"Unsupported action_type: {action_type}"
            self._env_state["last_action_result"] = "Action rejected"

        refresh_derived_state(self._env_state)

        done = self._env_state["finalized"] or self._env_state["remaining_steps"] <= 0

        # If budget is exhausted, convert to an actual terminal state before grading.
        if done and not self._env_state["finalized"] and self._env_state["remaining_steps"] <= 0:
            self._env_state["last_action_result"] = "Step budget exhausted"
            self._env_state["finalized"] = True

        reward = compute_step_reward(
            task=self._task,
            previous_state=previous_state,
            current_state=self._env_state,
            action_type=action_type,
            action_trace_entry=action_trace_entry,
            last_action_error=self._env_state["last_action_error"],
            done=done,
        )

        if done:
            grading = grade_episode(self._task, self._env_state)
            self._env_state["final_score"] = float(grading["final_score"])
            self._env_state["success"] = bool(grading["success"])
            self._env_state["grading_breakdown"] = grading
        else:
            self._env_state["final_score"] = 0.0
            self._env_state["success"] = False
            self._env_state["grading_breakdown"] = {}

        self._sync_public_state()
        return self._to_observation(reward=reward, done=done)

    @property
    def state(self) -> DependencyRiskMitigateState:
        self._sync_public_state()
        return self._public_state