# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
Inference script for Dependency Mitigate.

MANDATORY NOTES
- This file must be named `inference.py` and placed at the project root.
- OpenAI Client is used for all LLM calls.
- STDOUT must strictly emit:
    [START] ...
    [STEP] ...
    [END] ...
- One [STEP] line must be printed immediately after each env.step() returns.
- reward and rewards are formatted to 2 decimal places.
- done and success are lowercase booleans.
- error is the raw last_action_error string, or null if none.
"""

import asyncio
import json
import os
import textwrap
from typing import Any, Dict, List, Optional

from openai import OpenAI

from dependency_mitigate import DependencyRiskMitigateEnv
from dependency_mitigate.models import DependencyRiskMitigateAction

IMAGE_NAME = os.getenv("LOCAL_IMAGE_NAME") or os.getenv("IMAGE_NAME")
API_KEY = os.getenv("HF_TOKEN") or os.getenv("API_KEY")
API_BASE_URL = os.getenv("API_BASE_URL") or "https://router.huggingface.co/v1"
MODEL_NAME = os.getenv("MODEL_NAME") or "Qwen/Qwen2.5-72B-Instruct"
ENV_BASE_URL = os.getenv("ENV_BASE_URL") or "http://localhost:8000"

TASK_NAME = os.getenv("DEPENDENCY_MITIGATE_TASK", "cycle")
BENCHMARK = os.getenv("DEPENDENCY_MITIGATE_BENCHMARK", "dependency_mitigate")

MAX_STEPS = 8
TEMPERATURE = 0.2
MAX_TOKENS = 220


SYSTEM_PROMPT = textwrap.dedent(
    """
    You are solving a deterministic dependency-risk mitigation environment.

    Choose exactly one structured action per turn.

    Allowed action_type values:
    - inspect_package
    - inspect_vulnerability
    - upgrade_package
    - apply_temporary_mitigation
    - run_regression_checks
    - rollback_last_change
    - check_plan
    - finalize_plan

    Return strict JSON only with this schema:
    {
      "action_type": "...",
      "package_name": null or "string",
      "vulnerability_id": null or "string",
      "target_version": null or "string",
      "strategy_summary": "short optional string"
    }

    Prefer:
    - inspect before risky changes
    - fix critical vulnerabilities safely
    - run regression checks before finalization
    - finalize only when the plan is ready
    """
).strip()


def log_start(task: str, env: str, model: str) -> None:
    print(f"[START] task={task} env={env} model={model}", flush=True)


def log_step(step: int, action: str, reward: float, done: bool, error: Optional[str]) -> None:
    error_val = error if error else "null"
    print(
        f"[STEP] step={step} action={action} reward={reward:.2f} done={str(done).lower()} error={error_val}",
        flush=True,
    )


def log_end(success: bool, steps: int, score: float, rewards: List[float]) -> None:
    rewards_str = ",".join(f"{r:.2f}" for r in rewards)
    print(
        f"[END] success={str(success).lower()} steps={steps} score={score:.3f} rewards={rewards_str}",
        flush=True,
    )


def compact_observation(obs: Any) -> Dict[str, Any]:
    return {
        "task_id": getattr(obs, "task_id", ""),
        "difficulty": getattr(obs, "difficulty", ""),
        "release_id": getattr(obs, "release_id", ""),
        "days_until_release": getattr(obs, "days_until_release", 0),
        "steps_remaining": getattr(obs, "steps_remaining", 0),
        "packages": getattr(obs, "packages", []),
        "active_alerts": getattr(obs, "active_alerts", []),
        "regression_status": getattr(obs, "regression_status", "not_run"),
        "blocking_conflicts": getattr(obs, "blocking_conflicts", []),
        "plan_ready": getattr(obs, "plan_ready", False),
        "last_action_result": getattr(obs, "last_action_result", ""),
        "last_action_error": getattr(obs, "last_action_error", None),
    }


def build_user_prompt(step: int, observation: Any) -> str:
    return json.dumps(
        {
            "step": step,
            "observation": compact_observation(observation),
        },
        ensure_ascii=True,
    )


def safe_default_action(observation: Any) -> Dict[str, Any]:
    alerts = getattr(observation, "active_alerts", []) or []
    packages = getattr(observation, "packages", []) or []
    regression_status = getattr(observation, "regression_status", "not_run")
    plan_ready = getattr(observation, "plan_ready", False)

    for alert in alerts:
        if alert.get("description") == "inspect required":
            return {
                "action_type": "inspect_vulnerability",
                "package_name": None,
                "vulnerability_id": alert.get("id"),
                "target_version": None,
                "strategy_summary": "",
            }

    for pkg in packages:
        if not pkg.get("inspected", False):
            return {
                "action_type": "inspect_package",
                "package_name": pkg.get("name"),
                "vulnerability_id": None,
                "target_version": None,
                "strategy_summary": "",
            }

    if regression_status != "passed":
        return {
            "action_type": "run_regression_checks",
            "package_name": None,
            "vulnerability_id": None,
            "target_version": None,
            "strategy_summary": "",
        }

    if plan_ready:
        return {
            "action_type": "finalize_plan",
            "package_name": None,
            "vulnerability_id": None,
            "target_version": None,
            "strategy_summary": "",
        }

    return {
        "action_type": "check_plan",
        "package_name": None,
        "vulnerability_id": None,
        "target_version": None,
        "strategy_summary": "",
    }


def normalize_action_dict(data: Dict[str, Any], observation: Any) -> Dict[str, Any]:
    allowed_actions = {
        "inspect_package",
        "inspect_vulnerability",
        "upgrade_package",
        "apply_temporary_mitigation",
        "run_regression_checks",
        "rollback_last_change",
        "check_plan",
        "finalize_plan",
    }

    if not isinstance(data, dict):
        return safe_default_action(observation)

    action_type = data.get("action_type")
    if action_type not in allowed_actions:
        return safe_default_action(observation)

    return {
        "action_type": action_type,
        "package_name": data.get("package_name"),
        "vulnerability_id": data.get("vulnerability_id"),
        "target_version": data.get("target_version"),
        "strategy_summary": data.get("strategy_summary", ""),
    }


def get_model_action(client: OpenAI, step: int, observation: Any) -> Dict[str, Any]:
    try:
        completion = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(step, observation)},
            ],
            temperature=TEMPERATURE,
            max_tokens=MAX_TOKENS,
            stream=False,
        )
        text = (completion.choices[0].message.content or "").strip()
        return normalize_action_dict(json.loads(text), observation)
    except Exception:
        return safe_default_action(observation)


def action_to_log_string(action: Dict[str, Any]) -> str:
    return json.dumps(action, separators=(",", ":"), ensure_ascii=True)


async def main() -> None:
    client = OpenAI(base_url=API_BASE_URL, api_key=API_KEY)

    if IMAGE_NAME:
        env = await DependencyRiskMitigateEnv.from_docker_image(IMAGE_NAME)
    else:
        env = DependencyRiskMitigateEnv(base_url=ENV_BASE_URL)

    rewards: List[float] = []
    steps_taken = 0
    score = 0.0
    success = False
    last_observation = None

    log_start(task=TASK_NAME, env=BENCHMARK, model=MODEL_NAME)

    try:
        result = await env.reset()
        observation = result.observation
        last_observation = observation

        for step in range(1, MAX_STEPS + 1):
            if result.done:
                break

            action_dict = get_model_action(client, step, observation)
            action = DependencyRiskMitigateAction(**action_dict)

            result = await env.step(action)
            observation = result.observation
            last_observation = observation

            reward = float(result.reward or 0.0)
            done = bool(result.done)
            error = getattr(observation, "last_action_error", None)

            rewards.append(reward)
            steps_taken = step

            log_step(step, action_to_log_string(action_dict), reward, done, error)

            if done:
                break

        # Primary source: terminal observation metadata
        meta = getattr(last_observation, "metadata", {}) or {}
        grading = meta.get("grading_breakdown", {}) or {}

        score = float(
            meta.get(
                "score",
                meta.get(
                    "final_score",
                    grading.get("final_score", 0.0),
                ),
            )
            or 0.0
        )

        success = bool(
            meta.get(
                "success",
                grading.get("success", False),
            )
        )

        # Fallback to final state only if score is still missing
        if score == 0.0:
            try:
                state = await env.state()
                score = float(getattr(state, "final_score", 0.0) or 0.0)
            except Exception:
                score = 0.0

        score = min(max(score, 0.0), 1.0)

    finally:
        try:
            await env.close()
        except Exception:
            pass

        log_end(success, steps_taken, score, rewards)


if __name__ == "__main__":
    asyncio.run(main())