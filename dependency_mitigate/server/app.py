# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

"""
FastAPI application for the Dependency Mitigate Environment.

This module creates an HTTP server that exposes the
DependencyRiskMitigateEnvironment over HTTP and WebSocket endpoints,
compatible with EnvClient.

Endpoints:
 - POST /reset: Reset the environment
 - POST /step: Execute an action
 - GET /state: Get current environment state
 - GET /schema: Get action/observation schemas
 - WS /ws: WebSocket endpoint for persistent sessions

Usage:
 # Development (with auto-reload):
 uvicorn dependency_mitigate.server.app:app --reload --host 0.0.0.0 --port 8000

 # Production:
 uvicorn dependency_mitigate.server.app:app --host 0.0.0.0 --port 8000

 # Or run directly:
 python -m dependency_mitigate.server.app
"""

try:
    from openenv.core.env_server.http_server import create_app
except Exception as e:  # pragma: no cover
    raise ImportError(
        "openenv is required for the web interface. Install dependencies first."
    ) from e

try:
    from dependency_mitigate.models import (
        DependencyRiskMitigateAction,
        DependencyRiskMitigateObservation,
    )
    from dependency_mitigate.server.dependency_mitigate_environment import (
        DependencyRiskMitigateEnvironment,
    )
except ModuleNotFoundError:
    from ..models import (
        DependencyRiskMitigateAction,
        DependencyRiskMitigateObservation,
    )
    from .dependency_mitigate_environment import (
        DependencyRiskMitigateEnvironment,
    )


app = create_app(
    DependencyRiskMitigateEnvironment,
    DependencyRiskMitigateAction,
    DependencyRiskMitigateObservation,
    env_name="dependency_mitigate",
    max_concurrent_envs=1,
)


def main(host: str = "0.0.0.0", port: int = 8000) -> None:
    """
    Entry point for direct execution via python -m.
    """
    import uvicorn

    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", type=str, default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    main(host=args.host, port=args.port)