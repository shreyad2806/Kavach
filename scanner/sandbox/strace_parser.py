"""Structured parser for Linux strace output.

Runtime observations are derived from syscall names and parsed arguments rather
than matching arbitrary source/output text with regular expressions. This is
telemetry only: it never grants access or changes Cedar authorization.
"""
from __future__ import annotations

import ast
from datetime import datetime, timezone

from scanner.models.sandbox import SandboxEventType


_SECRET_MARKERS = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/.aws/credentials",
    "/.ssh/",
    "/proc/",
    "aws_secret",
    "aws_access_key",
    "api_key",
    "private_key",
)
_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
_PRIVILEGE_SYSCALLS = {
    "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid",
    "setfsuid", "setfsgid", "capset",
}
_DELETE_SYSCALLS = {"unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2"}
_EXEC_SYSCALLS = {"execve", "execveat"}
_OPEN_SYSCALLS = {"open", "openat", "openat2"}
_WRITE_SYSCALLS = {"write", "writev", "pwrite64", "pwritev", "pwritev2"}
_READ_SYSCALLS = {"read", "readv", "pread64", "preadv", "preadv2"}


def _split_syscall(line: str) -> tuple[str, list[str]] | None:
    """Parse one strace record, including optional PID prefixes and quoted args."""
    value = line.strip()
    if not value:
        return None

    first, separator, remainder = value.partition(" ")
    if separator and first.isdigit():
        value = remainder.lstrip()

    opening = value.find("(")
    if opening <= 0:
        return None
    name = value[:opening].strip()
    if not name or not (name[0].isalpha() or name[0] == "_"):
        return None
    if not all(ch.isalnum() or ch == "_" for ch in name):
        return None

    depth = 0
    quote = None
    escaped = False
    closing = None
    for index in range(opening + 1, len(value)):
        char = value[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if char == ")" and depth == 0:
                closing = index
                break
            depth = max(0, depth - 1)
    if closing is None:
        return None

    args_text = value[opening + 1:closing]
    return name, _split_arguments(args_text)


def _split_arguments(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    quote = None
    escaped = False
    for index, char in enumerate(value):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    tail = value[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _string_value(argument: str) -> str:
    value = argument.strip()
    if value.startswith(('"', "'")):
        try:
            parsed = ast.literal_eval(value)
            if isinstance(parsed, str):
                return parsed
        except (SyntaxError, ValueError):
            return value[1:-1]
    return value


def _classify(name: str, arguments: list[str]) -> tuple[SandboxEventType, bool] | None:
    joined = " ".join(_string_value(arg) for arg in arguments).casefold()

    if any(marker in joined for marker in _SECRET_MARKERS):
        return SandboxEventType.SECRET_ACCESS, True
    if name in _PRIVILEGE_SYSCALLS or name in {"chmod", "fchmod", "fchmodat", "chown", "fchown"}:
        return SandboxEventType.PRIVILEGE_ESCALATION, True
    if name in _DELETE_SYSCALLS:
        return SandboxEventType.FILE_DELETE, True
    if name in _EXEC_SYSCALLS:
        executable = _string_value(arguments[0]) if arguments else ""
        basename = executable.rsplit("/", 1)[-1].casefold()
        if basename in {"sh", "bash", "dash", "zsh"}:
            return SandboxEventType.SHELL_EXECUTION, True
        if basename in {"python", "python3", "python3.11", "node", "nodejs"}:
            # The sandbox's own interpreter launch is expected, not a threat.
            return SandboxEventType.PROCESS_SPAWN, False
        return SandboxEventType.PROCESS_SPAWN, True
    if name == "connect":
        # strace protocol family names are case-insensitive in our normalized
        # argument stream; compare against the normalized form.
        if "af_inet" in joined or "af_inet6" in joined:
            return SandboxEventType.NETWORK_CONNECT, True
        return None
    if name in {"sendto", "sendmsg"} and ("htons(53)" in joined or "sin_port=53" in joined):
        return SandboxEventType.DNS_LOOKUP, False
    if name in _OPEN_SYSCALLS:
        flags = " ".join(arguments[1:]).upper()
        if any(flag in flags for flag in _WRITE_FLAGS):
            return SandboxEventType.FILE_WRITE, False
        return SandboxEventType.FILE_READ, False
    if name in _WRITE_SYSCALLS:
        return SandboxEventType.FILE_WRITE, False
    if name in _READ_SYSCALLS:
        return SandboxEventType.FILE_READ, False
    return None


def observe(artifact_id: str, output: str) -> list[dict]:
    """Convert recognized syscall records into bounded, timestamped events."""
    events: list[dict] = []
    now = datetime.now(timezone.utc).isoformat()
    for line in output.splitlines():
        parsed = _split_syscall(line)
        if parsed is None:
            continue
        name, arguments = parsed
        classification = _classify(name, arguments)
        if classification is None:
            continue
        event_type, suspicious = classification
        detail = f"{name}({', '.join(arguments)})"
        events.append({
            "artifact_id": artifact_id,
            "event_type": event_type.value,
            "detail": detail[:300],
            "suspicious": suspicious,
            "timestamp": now,
        })
    return events


__all__ = ["observe"]
