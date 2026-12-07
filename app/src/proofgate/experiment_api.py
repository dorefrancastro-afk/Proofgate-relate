"""Serve optional verified experiment results with the sealed local decision board."""

import argparse
import asyncio
import json
from collections import defaultdict
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import Annotated, Literal

from fastapi import Request, Response
from fastapi.responses import FileResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from proofgate.api import _json_constant, _json_object
from proofgate.api_protocol import ApiError
from proofgate.api_responses import ExperimentStatus
from proofgate.api_schemas import Digest
from proofgate.local_server import serve_local
from proofgate.export_api import create_app as create_evidence_app
from proofgate.webapp import utc_now


_API = "/api/v1/experiments"
_ASSET = Path(__file__).resolve().parents[2] / "web" / "experiment.js"
_JS = "text/javascript"
_BOOT = b"\nimport {attachExperimentPanel} from './experiment.js';\nattachExperimentPanel(api);\n"
_MAX_BYTES = 1024 * 1024
_MAX_SAFE_INTEGER = 2**53 - 1
_STRATEGIES = {"B1", "B2", "P"}
_LABEL = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")]
_Natural = Annotated[int, Field(strict=True, ge=0, le=_MAX_SAFE_INTEGER)]
_Positive = Annotated[int, Field(strict=True, ge=1, le=_MAX_SAFE_INTEGER)]
_Fraction = Annotated[float, Field(strict=True, ge=0, le=_MAX_SAFE_INTEGER, allow_inf_nan=False)]
_Statistic = _Natural | _Fraction | None


class _Projection(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")


class _Critical(_Projection):
    matched: bool
    cases: _Positive


class _Timing(_Projection):
    n: _Natural
    p50_ns: _Statistic
    p95_ns: _Statistic


class _Phases(_Projection):
    total: _Timing


class _Recomputed(_Projection):
    total: _Natural
    p50: _Statistic


class _Arm(_Projection):
    strategy: Literal["B1", "B2", "P"]
    n_actions: _Positive
    n_affected: _Natural
    samples: _Positive
    attempted_samples: _Positive | None = None
    timings_ns: _Phases
    recalculated_checks: _Recomputed


class _ModelUsage(_Projection):
    calls: Annotated[int, Field(strict=True, ge=0, le=0)]
    cost_usd: None


class _Summary(_Projection):
    schema_version: Literal["proofgate.benchmark.summary.v1"]
    status: Literal["measured"]
    run_id: _LABEL
    critical: _Critical
    scale: Annotated[list[_Arm], Field(min_length=3, max_length=300)]
    model: _ModelUsage


class MeasuredExperiment(_Summary):
    summary_sha256: Digest


class _Manifest(_Projection):
    schema_version: Literal["proofgate.benchmark.manifest.v1"]
    run_id: _LABEL
    files_sha256: dict[str, Digest]


def _read_bytes(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("The report entry is not a regular file")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("The report entry exceeds the supported size")
    return raw


def _decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_json_object, parse_constant=_json_constant)


def _complete_timing(row):
    timing = row.timings_ns.total
    if not timing.n:
        return timing.p50_ns is None and timing.p95_ns is None
    return (timing.n == row.samples and timing.p50_ns is not None and timing.p95_ns is not None
            and timing.p50_ns <= timing.p95_ns)


def _counts_fit(row):
    attempted = row.attempted_samples
    return row.n_affected <= row.n_actions and (attempted is None or row.samples <= attempted)


def _coherent_arms(rows):
    groups = defaultdict(set)
    for row in rows:
        key = (row.n_actions, row.n_affected)
        arms = groups[key]
        if not _counts_fit(row) or row.strategy in arms or not _complete_timing(row):
            return False
        arms.add(row.strategy)
    return all(arms == _STRATEGIES for arms in groups.values())


def _measurement(directory):
    if directory is None:
        return None
    try:
        directory = directory.absolute()
        if directory.resolve(strict=True) != directory:
            return None
        manifest = _Manifest.model_validate(_decode(_read_bytes(directory / "manifest.json")))
        raw = _read_bytes(directory / "summary.json")
        digest = sha256(raw).hexdigest()
        if manifest.files_sha256.get("summary.json") != digest:
            return None
        summary = _Summary.model_validate(_decode(raw))
    except (OSError, ValueError, RecursionError):
        return None
    if summary.run_id != manifest.run_id or not summary.critical.matched or not _coherent_arms(summary.scale):
        return None
    return MeasuredExperiment(**summary.model_dump(), summary_sha256=digest)


def _take_route(app, path, methods):
    candidates = [route for route in app.router.routes if isinstance(route, APIRoute) and route.path == path]
    if len(candidates) != 1 or candidates[0].methods != methods:
        raise RuntimeError("The sealed experiment route or UI asset is unavailable")
    (route,) = candidates
    app.router.routes.remove(route)
    app.openapi_schema = None
    return route


def _attach_api(app, directory):
    inherited = _take_route(app, _API, {"GET"})

    async def experiment(request: Request):
        response = await inherited.endpoint(request)
        if response.status_code != 200:
            return response
        result = await asyncio.to_thread(_measurement, directory)
        return response if result is None else result

    app.add_api_route(_API, experiment, methods=["GET"], operation_id=inherited.operation_id,
                      response_model=ExperimentStatus | MeasuredExperiment,
                      responses={status: item for status, item in inherited.responses.items() if status != 200},
                      openapi_extra=inherited.openapi_extra)


def _attach_panel(app):
    inherited = _take_route(app, "/assets/ui.js", {"GET", "HEAD"})

    async def ui():
        asset = await inherited.endpoint()
        content = await asyncio.to_thread(Path(asset.path).read_bytes)
        return Response(content + _BOOT, media_type=_JS)

    async def panel():
        if _ASSET.is_symlink() or _ASSET.resolve().parent != _ASSET.parent or not _ASSET.is_file():
            raise ApiError(404, "ASSET_MISSING", "The local experiment panel is unavailable.")
        return FileResponse(_ASSET, media_type=_JS)

    app.add_api_route("/assets/ui.js", ui, methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/assets/experiment.js", panel, methods=["GET", "HEAD"], include_in_schema=False)


def create_app(data_dir: Path, port: int, *, measurement_dir: Path | None = None, **options):
    app = create_evidence_app(data_dir, port, **options)
    _attach_api(app, measurement_dir)
    _attach_panel(app)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--measurement-dir", type=Path)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--fixture-clock", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()
    clock = None if args.fixture_clock else utc_now
    serve_local(args.port, lambda: create_app(args.data_dir, args.port, clock=clock,
                                             measurement_dir=args.measurement_dir))


if __name__ == "__main__":
    main()
