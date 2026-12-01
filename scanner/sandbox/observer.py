"""Typed observer for syscall telemetry emitted by the isolated sandbox."""
from scanner.models.sandbox import SandboxEvent
from scanner.sandbox.strace_parser import observe as observe_records


def observe(artifact_id: str, output: str) -> list[SandboxEvent]:
    """Parse strace records and return validated event objects.

    Arbitrary stdout/stderr text is intentionally ignored. The observer is
    telemetry only; Cedar remains the authorization authority.
    """
    return [
        SandboxEvent.model_validate(record)
        for record in observe_records(artifact_id, output)
    ]
