# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""Dependency Risk Mitigate Environment Client."""

from typing import Any, Dict

from openenv.core import EnvClient
from openenv.core.client_types import StepResult

from .models import (
    DependencyRiskMitigateAction,
    DependencyRiskMitigateObservation,
    DependencyRiskMitigateState,
)


class DependencyRiskMitigateEnv(
    EnvClient[
        DependencyRiskMitigateAction,
        DependencyRiskMitigateObservation,
        DependencyRiskMitigateState,
    ]
):
    """
    Client for the Dependency Risk Mitigate Environment.
    """

    def _step_payload(self, action: DependencyRiskMitigateAction) -> Dict[str, Any]:
        return {
            "action_type": action.action_type,
            "package_name": action.package_name,
            "vulnerability_id": action.vulnerability_id,
            "target_version": action.target_version,
            "strategy_summary": action.strategy_summary,
        }

    def _parse_result(
        self, payload: Dict[str, Any]
    ) -> StepResult[DependencyRiskMitigateObservation]:
        obs_data = payload.get("observation", {})

        observation = DependencyRiskMitigateObservation(
            task_id=obs_data.get("task_id", ""),
            difficulty=obs_data.get("difficulty", ""),
            release_id=obs_data.get("release_id", ""),
            days_until_release=obs_data.get("days_until_release", 0),
            service_criticality=obs_data.get("service_criticality", ""),
            steps_remaining=obs_data.get("steps_remaining", 0),
            packages=obs_data.get("packages", []),
            active_alerts=obs_data.get("active_alerts", []),
            regression_status=obs_data.get("regression_status", "not_run"),
            mitigation_status=obs_data.get("mitigation_status", {}),
            unresolved_critical_count=obs_data.get("unresolved_critical_count", 0),
            blocking_conflicts=obs_data.get("blocking_conflicts", []),
            plan_ready=obs_data.get("plan_ready", False),
            last_action_result=obs_data.get("last_action_result", ""),
            last_action_error=obs_data.get("last_action_error"),
            available_actions=obs_data.get("available_actions", []),
            done=payload.get("done", False),
            reward=payload.get("reward"),
            metadata=obs_data.get("metadata", {}),
        )

        return StepResult(
            observation=observation,
            reward=payload.get("reward"),
            done=payload.get("done", False),
        )

    def _parse_state(self, payload: Dict[str, Any]) -> DependencyRiskMitigateState:
        return DependencyRiskMitigateState(
            task_id=payload.get("task_id", ""),
            difficulty=payload.get("difficulty", ""),
            release_id=payload.get("release_id", ""),
            finalized=payload.get("finalized", False),
            unresolved_critical_count=payload.get("unresolved_critical_count", 0),
            regression_status=payload.get("regression_status", "not_run"),
            blocking_conflicts=payload.get("blocking_conflicts", []),
            final_score=payload.get("final_score", 0.0),
            action_trace=payload.get("action_trace", []),
            episode_id=payload.get("episode_id"),
            step_count=payload.get("step_count", 0),
        )