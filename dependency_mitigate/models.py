# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
Typed data models for the Dependency Risk Mitigate environment.

This file replaces the placeholder echo-environment models from the
judge boilerplate with structured action / observation / state models
that are suitable for deterministic release-engineering tasks.
"""

from typing import Any, Dict, List, Literal, Optional

from openenv.core.env_server.types import Action, Observation, State
from pydantic import Field

ActionType = Literal[
    "inspect_package",
    "inspect_vulnerability",
    "upgrade_package",
    "apply_temporary_mitigation",
    "run_regression_checks",
    "rollback_last_change",
    "check_plan",
    "finalize_plan",
]


class DependencyRiskMitigateAction(Action):
    """
    Structured action for the dependency risk mitigation environment.

    Notes:
    - We keep strategy_summary optional for realism, but grading will NOT
      depend on prose content.
    - package_name and vulnerability_id are separate to avoid ambiguity.
    """

    action_type: ActionType = Field(..., description="Action to perform")

    package_name: Optional[str] = Field(
        default=None,
        description="Target package name for package-related actions",
    )

    vulnerability_id: Optional[str] = Field(
        default=None,
        description="Target vulnerability identifier for inspect_vulnerability",
    )

    target_version: Optional[str] = Field(
        default=None,
        description="Requested target version for upgrade_package",
    )

    strategy_summary: Optional[str] = Field(
        default=None,
        description="Optional free-text summary when finalizing. Not used by the grader.",
    )


class DependencyRiskMitigateObservation(Observation):
    """
    Observation returned to the agent after reset() and each step().

    Design goals:
    - compact
    - deterministic
    - descriptive enough for recovery after a bad action
    """

    task_id: str = Field(..., description="Current task identifier")
    difficulty: str = Field(..., description="Task difficulty level")
    release_id: str = Field(..., description="Release / service identifier")

    days_until_release: int = Field(
        ...,
        description="Days remaining before release",
    )

    service_criticality: str = Field(
        ...,
        description="Business criticality of the service",
    )

    steps_remaining: int = Field(
        ...,
        description="Remaining step budget",
    )

    packages: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Visible package snapshot for the agent",
    )

    active_alerts: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Visible vulnerability alerts",
    )

    regression_status: str = Field(
        default="not_run",
        description="Regression check status: not_run / passed / failed",
    )

    mitigation_status: Dict[str, bool] = Field(
        default_factory=dict,
        description="Temporary mitigations applied by package",
    )

    unresolved_critical_count: int = Field(
        default=0,
        description="Count of unresolved critical vulnerabilities",
    )

    blocking_conflicts: List[str] = Field(
        default_factory=list,
        description="Current blocking compatibility conflicts",
    )

    plan_ready: bool = Field(
        default=False,
        description="Whether the current plan is safe enough to finalize",
    )

    last_action_result: str = Field(
        default="",
        description="Human-readable result of the most recent action",
    )

    last_action_error: Optional[str] = Field(
        default=None,
        description="Raw error text for the most recent action, if any",
    )

    available_actions: List[str] = Field(
        default_factory=list,
        description="List of allowed action names",
    )


class DependencyRiskMitigateState(State):
    """
    Public state returned by state().

    This should stay compact and stable because validators and client code
    may depend on it.
    """

    episode_id: Optional[str] = Field(
        default=None,
        description="Current episode identifier",
    )

    step_count: int = Field(
        default=0,
        description="Number of steps executed in the current episode",
    )

    task_id: str = Field(default="", description="Current task identifier")
    difficulty: str = Field(default="", description="Task difficulty level")
    release_id: str = Field(default="", description="Release / service identifier")

    finalized: bool = Field(default=False, description="Whether episode is finished")

    unresolved_critical_count: int = Field(
        default=0,
        description="Count of unresolved critical vulnerabilities",
    )

    regression_status: str = Field(
        default="not_run",
        description="Regression check status",
    )

    blocking_conflicts: List[str] = Field(
        default_factory=list,
        description="Current blocking compatibility conflicts",
    )

    final_score: float = Field(
        default=0.0,
        description="Final normalized score in [0, 1]",
    )

    action_trace: List[str] = Field(
        default_factory=list,
        description="Ordered action trace for deterministic grading",
    )