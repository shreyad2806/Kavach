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

import io
import os
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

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

def _run_traced(command: list[str], tmpdir: str, timeout: int, timeout_message: str):
    """Run an artifact under strace with a minimal environment and process-group cleanup."""
    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": tmpdir,
        "TMPDIR": tmpdir,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    process = None
    try:
        process = subprocess.Popen(
            ["strace", "-f", "-e", "trace=network,file,process", "-s", "200", *command],
            cwd=tmpdir,
            env=safe_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            close_fds=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
            return stdout + "\n" + stderr, None, True, timeout_message
        return stdout + "\n" + stderr, process.returncode, True, None
    except FileNotFoundError:
        return "", None, False, "Required runtime or strace binary is not installed"
    except Exception as exc:
        return "", None, False, f"Sandbox execution failed: {type(exc).__name__}"


def _run_node(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    return _run_traced(["node", str(entrypoint)], tmpdir, 30, "Node.js execution timed out after 30s")


def _run_python(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    return _run_traced(["python", str(entrypoint)], tmpdir, 30, "Python execution timed out after 30s")


def _run_shell(entrypoint: Path, tmpdir: str) -> tuple[str, int | None, bool, str | None]:
    return _run_traced(["bash", str(entrypoint)], tmpdir, 30, "Shell execution timed out after 30s")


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


MAX_ARCHIVE_MEMBERS = 2000
MAX_EXTRACTED_BYTES = 200 * 1024 * 1024


def _safe_archive_target(root: Path, member_name: str) -> Path | None:
    """Resolve an archive path and reject absolute paths and traversal."""
    normalized = member_name.replace("\\", "/")
    relative = PurePosixPath(normalized)
    if relative.is_absolute() or not relative.parts:
        return None
    if any(part in {".", ".."} for part in relative.parts):
        return None
    if relative.parts[0].endswith(":"):
        return None
    root_path = root.resolve()
    target = (root_path / Path(*relative.parts)).resolve()
    try:
        target.relative_to(root_path)
    except ValueError:
        return None
    return target


def _try_extract(local_file: Path, artifact_dir: Path) -> None:
    """Safely extract bounded tar/zip archives without links or path traversal."""
    data = local_file.read_bytes()

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            members = archive.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Archive contains too many entries")
            total_size = 0
            for member in members:
                target = _safe_archive_target(artifact_dir, member.name)
                if target is None or member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    continue
                if member.isfile():
                    total_size += member.size
                    if member.size < 0 or total_size > MAX_EXTRACTED_BYTES:
                        raise ValueError("Archive expands beyond the extraction limit")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    continue
                with source, target.open("xb") as destination:
                    shutil.copyfileobj(source, destination, length=1024 * 1024)
        return
    except (tarfile.TarError, OSError, ValueError):
        pass

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Archive contains too many entries")
            total_size = 0
            for member in members:
                target = _safe_archive_target(artifact_dir, member.filename)
                mode = (member.external_attr >> 16) & 0o170000
                if target is None or stat.S_ISLNK(mode):
                    continue
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                total_size += member.file_size
                if member.file_size < 0 or total_size > MAX_EXTRACTED_BYTES:
                    raise ValueError("Archive expands beyond the extraction limit")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open("xb") as destination:
                    shutil.copyfileobj(source, destination, length=1024 * 1024)
        return
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        pass

    # A single source file is treated as Python only when it looks like source.
    try:
        source_text = data.decode("utf-8")
        if any(marker in source_text for marker in ("import ", "def ", "class ")):
            (artifact_dir / "artifact.py").write_bytes(data)
    except UnicodeDecodeError:
        pass


if __name__ == "__main__":
    main()
