"""Verify the public dependency evidence used in the isolated FC demo."""
from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json
import re


DATA = Path(__file__).resolve().parents[3] / "docs/final-closure/public-data/checkout"
ARTIFACTS = ("checkout-v4.1.0", "checkout-v4.2.2", "checkout-v4.3.0")
MANIFEST_SHA256 = "4039cb612c8104ae2f8660856714d0f16bf0fdeb3eba279c541facfbfede860b"
PACKAGE = "undici"


@dataclass(frozen=True)
class ResolvedPackage:
    name: str
    version: str
    requires: tuple[str, ...]


def _verified(name, expected):
    raw = (DATA / name).read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"Public source SHA-256 mismatch: {name}")
    return raw


def metadata():
    return json.loads(_verified("manifest.json", MANIFEST_SHA256))


def _source(artifact_id):
    if artifact_id not in ARTIFACTS:
        raise ValueError("Artifact is outside the public demo catalogue")
    return metadata()["snapshots"][artifact_id]


def snapshot(artifact_id):
    source = _source(artifact_id)
    return _verified(source["file"], source["sha256"])


def advisory():
    source = metadata()["advisory"]
    return json.loads(_verified(source["file"], source["sha256"]))


def _resolve(path, dependency, packages):
    while path:
        candidate = f"{path}/node_modules/{dependency}"
        if candidate in packages:
            return candidate
        path = path.rpartition("/node_modules/")[0]
    candidate = f"node_modules/{dependency}"
    return candidate if candidate in packages else None


def runtime(artifact_id):
    """Traverse the locked runtime closure, resolving nested installs before hoists."""
    packages = json.loads(snapshot(artifact_id))["packages"]
    result = {}
    queue = deque([""])
    while queue:
        path = queue.popleft()
        if path in result:
            continue
        package = packages[path]
        optional = package.get("optionalDependencies", {})
        dependency_names = set(package.get("dependencies", {})) | set(optional)
        edges = []
        for dependency in sorted(dependency_names):
            target = _resolve(path, dependency, packages)
            if target is None:
                if dependency not in optional:
                    raise ValueError(f"Unresolved runtime package: {dependency}")
                continue
            edges.append(target)
        name = path.rsplit("node_modules/", 1)[-1] if path else "actions/checkout"
        result[path] = ResolvedPackage(name, package["version"], tuple(edges))
        queue.extend(edges)
    return result


def _version(value):
    if not re.fullmatch(r"5\.\d+\.\d+", value):
        raise ValueError("Public exercise admits only the reviewed undici 5.x release line")
    return tuple(map(int, value.split(".")))


def _affected_limit():
    record = advisory()
    if record["withdrawn_at"] is not None:
        raise ValueError("The pinned advisory has been withdrawn")
    (boundary,) = [entry for entry in record["vulnerabilities"] if entry["first_patched_version"].startswith("5.")]
    limit = boundary["first_patched_version"]
    if boundary["package"] != PACKAGE or boundary["range"] != f"< {limit}":
        raise ValueError("Unexpected advisory range for the experimental policy")
    return _version(limit)


def affected_versions():
    limit = _affected_limit()
    return frozenset(item.version for artifact_id in ARTIFACTS for item in runtime(artifact_id).values()
                     if item.name == PACKAGE and _version(item.version) < limit)


def dependency_review(artifact_id, advisory_published):
    """The scope is one published advisory and three pinned artifact manifests."""
    resolved = runtime(artifact_id)
    if type(advisory_published) is not bool:
        raise ValueError("A persisted Boolean advisory cut is required")
    if not advisory_published:
        return True
    limit = _affected_limit()
    return not any(item.name == PACKAGE and _version(item.version) < limit for item in resolved.values())


def source_binding(artifact_id, advisory_published):
    source = _source(artifact_id) if dependency_review(artifact_id, advisory_published) else metadata()["advisory"]
    return {key: source[key] for key in ("url", "sha256", "reference", "published_at")}
