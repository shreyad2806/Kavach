"""
Fargate sandbox entrypoint — multi-language execution.

Supports:
  Python  — executed under strace
  Shell   — executed under strace (bash/sh scripts)
  Binary  — static inspection only (strings + file command), no execution
  Other   — static inspection only

Environment variables:
  ARTIFACT_ID           — artifact to sandbox
  SCANNER_BUCKET        — S3 bucket name
  SANDBOX_RESULTS_TABLE — DynamoDB table to write the report to
"""

import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import boto3

from scanner.sandbox.strace_parser import observe


# ---------------------------------------------------------------------------
# File type detection
# ---------------------------------------------------------------------------

def _detect_type(artifact_dir: Path) -> tuple[str, Path | None]:
    """
    Returns (file_type, entrypoint_path).
    file_type: 'python' | 'shell' | 'binary' | 'unknown'
    """
    # Python
    for candidate in ("setup.py", "main.py", "app.py", "__main__.py"):
        p = artifact_dir / candidate
        if p.exists():
            return "python", p
    py_files = list(artifact_dir.rglob("*.py"))
    if py_files:
        return "python", py_files[0]

    # JavaScript / TypeScript
    for candidate in ("index.js", "main.js", "app.js", "index.ts", "main.ts"):
        p = artifact_dir / candidate
        if p.exists():
            return "javascript", p
    js_files = list(artifact_dir.rglob("*.js"))
    if js_files:
        return "javascript", js_files[0]

    # Shell scripts
    for ext in ("*.sh", "*.bash"):
        sh_files = list(artifact_dir.rglob(ext))
        if sh_files:
            return "shell", sh_files[0]

    # Binary / ELF
    for f in artifact_dir.rglob("*"):
        if f.is_file() and not f.suffix:
            try:
                magic = f.read_bytes()[:4]
                if magic[:4] == b"\x7fELF":
                    return "binary", f
            except Exception:
                pass

    return "unknown", None


# ---------------------------------------------------------------------------
# Execution strategies
# ---------------------------------------------------------------------------

def _run_node(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    try:
        result = subprocess.run(
            ["strace", "-f", "-e", "trace=network,file,process", "-s", "200",
             "node", str(entrypoint)],
            capture_output=True, text=True, timeout=30, cwd=tmpdir,
        )
        return result.stdout + "\n" + result.stderr, result.returncode, True, None
    except subprocess.TimeoutExpired:
        return "", None, True, "Node.js execution timed out after 30s"
    except FileNotFoundError:
        return "", None, False, "node not installed"
    except Exception as e:
        return "", None, False, str(e)


def _run_python(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    try:
        result = subprocess.run(
            ["strace", "-f", "-e", "trace=network,file,process", "-s", "200",
             "python", str(entrypoint)],
            capture_output=True, text=True, timeout=30, cwd=tmpdir,
        )
        return result.stdout + "\n" + result.stderr, result.returncode, True, None
    except subprocess.TimeoutExpired:
        return "", None, True, "Execution timed out after 30s"
    except Exception as e:
        return "", None, False, str(e)


def _run_shell(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    try:
        result = subprocess.run(
            ["strace", "-f", "-e", "trace=network,file,process", "-s", "200",
             "bash", str(entrypoint)],
            capture_output=True, text=True, timeout=30, cwd=tmpdir,
        )
        return result.stdout + "\n" + result.stderr, result.returncode, True, None
    except subprocess.TimeoutExpired:
        return "", None, True, "Shell execution timed out after 30s"
    except Exception as e:
        return "", None, False, str(e)


def _inspect_binary(binary_path: Path) -> tuple[str, int | None, bool, str | None]:
    """
    For binaries: run 'strings' to extract readable content for signal matching.
    Never execute the binary.
    """
    try:
        result = subprocess.run(
            ["strings", "-n", "8", str(binary_path)],
            capture_output=True, text=True, timeout=15,
        )
        return result.stdout, 0, False, "Binary inspected via strings (not executed)"
    except Exception as e:
        return "", None, False, f"Binary inspection failed: {e}"


# ---------------------------------------------------------------------------
# AWS helpers
# ---------------------------------------------------------------------------

def _s3():
    return boto3.client("s3")


def _ddb():
    return boto3.resource("dynamodb")


def _write_report(table_name: str, report: dict) -> None:
    table = _ddb().Table(table_name)
    clean = {k: v for k, v in report.items() if v is not None}
    table.put_item(Item=clean)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    artifact_id = os.environ["ARTIFACT_ID"]
    bucket = os.environ["SCANNER_BUCKET"]
    results_table = os.environ["SANDBOX_RESULTS_TABLE"]
    now = datetime.now(timezone.utc).isoformat()

    # Discover the actual S3 key by listing the quarantine prefix for this artifact
    quarantine_prefix = f"quarantine/{artifact_id}/"
    quarantine_key = None
    try:
        resp = _s3().list_objects_v2(Bucket=bucket, Prefix=quarantine_prefix, MaxKeys=1)
        contents = resp.get("Contents", [])
        if contents:
            quarantine_key = contents[0]["Key"]
    except Exception:
        pass

    if not quarantine_key:
        quarantine_key = f"quarantine/{artifact_id}/artifact"  # fallback

    with tempfile.TemporaryDirectory() as tmpdir:
        artifact_dir = Path(tmpdir) / "artifact"
        artifact_dir.mkdir()
        local_file = artifact_dir / "artifact"

        try:
            _s3().download_file(bucket, quarantine_key, str(local_file))
        except Exception as e:
            _write_report(results_table, {
                "artifact_id": artifact_id,
                "executed": False,
                "events": [],
                "suspicious_event_count": 0,
                "execution_error": f"Failed to download artifact: {e}",
                "timestamp": now,
            })
            return

        # Try to extract archive
        _try_extract(local_file, artifact_dir)

        file_type, entrypoint = _detect_type(artifact_dir)

        if not entrypoint:
            _write_report(results_table, {
                "artifact_id": artifact_id,
                "executed": False,
                "events": [],
                "suspicious_event_count": 0,
                "execution_error": f"No executable entrypoint found (type: {file_type})",
                "timestamp": now,
            })
            return

        started = time.monotonic()

        if file_type == "python":
            output, exit_code, executed, error = _run_python(entrypoint, tmpdir)
        elif file_type == "javascript":
            output, exit_code, executed, error = _run_node(entrypoint, tmpdir)
        elif file_type == "shell":
            output, exit_code, executed, error = _run_shell(entrypoint, tmpdir)
        elif file_type == "binary":
            output, exit_code, executed, error = _inspect_binary(entrypoint)
        else:
            output, exit_code, executed, error = "", None, False, "Unknown file type — not executed"

        duration = round(time.monotonic() - started, 2)
        events = observe(artifact_id, output)
        suspicious_count = sum(1 for e in events if e["suspicious"])

        _write_report(results_table, {
            "artifact_id": artifact_id,
            "executed": executed,
            "exit_code": exit_code,
            "events": events,
            "suspicious_event_count": suspicious_count,
            "execution_error": error,
            "duration_seconds": duration,
            "timestamp": now,
        })


def _try_extract(local_file: Path, artifact_dir: Path) -> None:
    """Try to extract the file as an archive in-place, with path traversal protection."""
    import tarfile
    import zipfile
    import io

    data = local_file.read_bytes()

    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            safe_members = [
                m for m in tf.getmembers()
                if not m.name.startswith("/") and ".." not in m.name
            ]
            tf.extractall(path=str(artifact_dir), members=safe_members)
        return
    except Exception:
        pass

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                if member.startswith("/") or ".." in member:
                    continue
                zf.extract(member, path=str(artifact_dir))
        return
    except Exception:
        pass

    # Not an archive — rename to artifact.py if it looks like Python
    try:
        text = data.decode("utf-8", errors="ignore")
        if "import " in text or "def " in text or "class " in text:
            (artifact_dir / "artifact.py").write_bytes(data)
    except Exception:
        pass


if __name__ == "__main__":
    main()
