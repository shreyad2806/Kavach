"""Compatibility export for structured strace telemetry parsing.

Runtime signals are derived from parsed syscall records, not regex scans over
arbitrary source text. Authorization remains owned by Shield and Cedar.
"""
from scanner.sandbox.strace_parser import observe

__all__ = ["observe"]
