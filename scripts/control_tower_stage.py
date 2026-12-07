"""Stage verified build contexts for docker-compose.control-tower.yml.

The production images are built from exact, accepted source revisions, never
from whatever the checkout holds. This script resolves full commit IDs,
archives the backend, database and frontend trees with ``git archive``, adds
the reviewed packaging files and writes:

* ``<output>/backend`` and ``<output>/frontend``: the Docker build contexts;
* ``<output>/build.env``: non-secret Compose values (contexts and revisions);
* ``<output>/provenance.json``: commits, trees, archive digests and packaging
  file digests.

Usage from a clone that contains both revisions::

    python -I -B scripts/control_tower_stage.py \
        --backend-commit <40-hex> --frontend-commit <40-hex> \
        --expected-frontend-tree <40-hex> --packaging-commit <40-hex> \
        --output <new directory outside the clone>

It reads Git objects only. It never checks out, merges or changes the clone.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

FULL_ID = re.compile(r"^[0-9a-f]{40}$")
# Reproducible archives: no line-ending conversion, whatever the clone's settings.
GIT = ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf"]
PACKAGING_FILES = {
    "backend/Dockerfile": "backend/Dockerfile",
    "docker/control-tower/backend_serve.py": "backend/packaging/backend_serve.py",
    "frontend/Dockerfile": "frontend/Dockerfile",
}
NEXTJS_MARKERS = ("package.json", "pnpm-lock.yaml", "app/api/operator/[operation]/route.ts",
                  "app/api/dashboard/[source]/route.ts", "lib/api-origin.ts")


class StageError(RuntimeError):
    """The requested staging is unsafe or does not match the accepted revisions."""


def _git(repo: Path, *args: str) -> bytes:
    result = subprocess.run([*GIT, "-C", str(repo), *args], capture_output=True, check=False)
    if result.returncode != 0:
        raise StageError(f"git {args[0]} failed")
    return result.stdout


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_commit(repo: Path, value: str) -> str:
    if not FULL_ID.fullmatch(value):
        raise StageError("revisions must be full 40-character commit IDs")
    try:
        kind = _git(repo, "cat-file", "-t", value).decode().strip()
    except StageError:
        raise StageError(f"commit {value} is not present in this clone") from None
    if kind != "commit":
        raise StageError(f"{value} is not a commit")
    return value


def _tree(repo: Path, spec: str) -> str:
    value = _git(repo, "rev-parse", "--verify", "--end-of-options", spec).decode().strip()
    if not FULL_ID.fullmatch(value):
        raise StageError(f"cannot resolve {spec}")
    return value


def check_output_directory(repo: Path, output: Path) -> Path:
    output = output.resolve()
    repo = repo.resolve()
    if output == repo or repo in output.parents:
        raise StageError("the output directory must be outside the clone")
    if output.exists() and any(output.iterdir()):
        raise StageError("the output directory must be new or empty")
    return output


def _extract(repo: Path, commit: str, path: str, destination: Path) -> str:
    # Archiving the commit (not a bare tree) stamps entries with the commit
    # time, so the same revision always gives the same archive digest.
    archive = _git(repo, "archive", "--format=tar", commit, "--", path)
    prefix = f"{path}/"
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        members = []
        for member in bundle.getmembers():
            if not member.name.startswith(prefix):
                continue
            member.name = member.name[len(prefix):]
            if member.name:
                members.append(member)
        bundle.extractall(destination, members=members, filter="data")
    return _sha256(archive)


def _packaging_bytes(repo: Path, commit: str | None, path: str) -> bytes:
    if commit is not None:
        return _git(repo, "show", f"{commit}:{path}")
    # Development only: the reviewed file from the working tree, LF-normalised.
    return (repo / path).read_bytes().replace(b"\r\n", b"\n")


def stage(repo: Path, *, backend_commit: str, frontend_commit: str, packaging_commit: str | None,
          expected_frontend_tree: str, output: Path) -> dict:
    repo = repo.resolve()
    output = check_output_directory(repo, output)
    backend_commit = resolve_commit(repo, backend_commit)
    frontend_commit = resolve_commit(repo, frontend_commit)
    if packaging_commit is not None:
        packaging_commit = resolve_commit(repo, packaging_commit)
    if not FULL_ID.fullmatch(expected_frontend_tree):
        raise StageError("the expected frontend tree must be a full 40-character ID")
    frontend_subtree = _tree(repo, f"{frontend_commit}:frontend")
    if frontend_subtree != expected_frontend_tree:
        raise StageError("the frontend revision does not carry the expected frontend tree")

    output.mkdir(parents=True, exist_ok=True)
    backend_dir, frontend_dir = output / "backend", output / "frontend"
    record: dict = {
        "schema": "openassetwatch.control-tower.stage.v1",
        "staged_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "backend": {
            "commit": backend_commit,
            "root_tree": _tree(repo, f"{backend_commit}^{{tree}}"),
            "subtree": _tree(repo, f"{backend_commit}:backend"),
            "app_subtree": _tree(repo, f"{backend_commit}:backend/app"),
            "database_subtree": _tree(repo, f"{backend_commit}:database"),
            "archive_sha256": _extract(repo, backend_commit, "backend", backend_dir),
            "database_archive_sha256": _extract(repo, backend_commit, "database", backend_dir / "database"),
        },
        "frontend": {
            "commit": frontend_commit,
            "root_tree": _tree(repo, f"{frontend_commit}^{{tree}}"),
            "subtree": frontend_subtree,
            "archive_sha256": _extract(repo, frontend_commit, "frontend", frontend_dir),
        },
        "packaging": {"source": "commit" if packaging_commit else "worktree",
                      "commit": packaging_commit, "files": {}},
    }
    missing = [marker for marker in NEXTJS_MARKERS if not (frontend_dir / marker).is_file()]
    package = json.loads((frontend_dir / "package.json").read_text(encoding="utf-8")) if not missing else {}
    if missing or "next" not in package.get("dependencies", {}):
        raise StageError("the frontend context is not the Next.js application")
    for source, target in PACKAGING_FILES.items():
        data = _packaging_bytes(repo, packaging_commit, source)
        (output / target).parent.mkdir(parents=True, exist_ok=True)
        (output / target).write_bytes(data)
        record["packaging"]["files"][source] = {"staged_as": target, "sha256": _sha256(data)}

    build_values = {
        "OAW_BACKEND_CONTEXT": backend_dir.as_posix(),
        "OAW_FRONTEND_CONTEXT": frontend_dir.as_posix(),
        "OAW_BACKEND_COMMIT": backend_commit,
        "OAW_BACKEND_TREE": record["backend"]["subtree"],
        "OAW_FRONTEND_COMMIT": frontend_commit,
        "OAW_FRONTEND_TREE": frontend_subtree,
        "OAW_PACKAGING_COMMIT": packaging_commit or "worktree",
    }
    (output / "build.env").write_text("".join(f"{key}={value}\n" for key, value in build_values.items()),
                                      encoding="utf-8")
    (output / "provenance.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stage verified Control Tower build contexts.")
    parser.add_argument("--backend-commit", required=True)
    parser.add_argument("--frontend-commit", required=True)
    parser.add_argument("--expected-frontend-tree", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--packaging-commit")
    source.add_argument("--packaging-from-worktree", action="store_true",
                        help="development only: take packaging files from the working tree")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    try:
        record = stage(repo, backend_commit=args.backend_commit, frontend_commit=args.frontend_commit,
                       packaging_commit=None if args.packaging_from_worktree else args.packaging_commit,
                       expected_frontend_tree=args.expected_frontend_tree, output=args.output)
    except StageError as exc:
        print(f"control_tower_stage: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"output": args.output.resolve().as_posix(), "backend": record["backend"]["commit"],
                      "frontend": record["frontend"]["commit"], "frontend_subtree": record["frontend"]["subtree"],
                      "packaging": record["packaging"]["commit"] or "worktree"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
