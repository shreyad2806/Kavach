from scanner.models.sandbox import SandboxEventType
from scanner.sandbox.strace_parser import observe


def test_parses_connect_syscall_with_pid_prefix():
    events = observe(
        "artifact-1",
        '1234 connect(3, {sa_family=AF_INET, sin_port=htons(443), '
        'sin_addr=inet_addr("203.0.113.8")}, 16) = 0',
    )
    assert len(events) == 1
    assert events[0]["event_type"] == SandboxEventType.NETWORK_CONNECT.value
    assert events[0]["suspicious"] is True


def test_parses_file_open_flags_and_secret_paths():
    output = (
        'openat(AT_FDCWD, "/tmp/output.bin", O_WRONLY|O_CREAT|O_TRUNC, 0600) = 3\n'
        'openat(AT_FDCWD, "/home/agent/.aws/credentials", O_RDONLY) = 4'
    )
    events = observe("artifact-2", output)
    assert [event["event_type"] for event in events] == [
        SandboxEventType.FILE_WRITE.value,
        SandboxEventType.SECRET_ACCESS.value,
    ]
    assert events[1]["suspicious"] is True


def test_parses_shell_exec_and_privilege_syscalls():
    output = (
        'execve("/bin/bash", ["bash", "-c", "id"], 0x7ffd) = 0\n'
        'setuid(0) = 0'
    )
    events = observe("artifact-3", output)
    assert [event["event_type"] for event in events] == [
        SandboxEventType.SHELL_EXECUTION.value,
        SandboxEventType.PRIVILEGE_ESCALATION.value,
    ]


def test_ignores_non_syscall_output_and_unrecognized_syscalls():
    events = observe(
        "artifact-4",
        "this source contains the word execve but is not a syscall\n"
        "getpid() = 1234",
    )
    assert events == []


def test_parses_dns_sendto():
    events = observe(
        "artifact-5",
        'sendto(3, "query", 5, 0, {sa_family=AF_INET, sin_port=htons(53)}, 16) = 5',
    )
    assert len(events) == 1
    assert events[0]["event_type"] == SandboxEventType.DNS_LOOKUP.value
    assert events[0]["suspicious"] is False


def test_sandbox_interpreter_startup_is_not_marked_suspicious():
    events = observe("artifact-6", 'execve("/usr/local/bin/python3", ["python3", "main.py"], 0x7ffd) = 0')
    assert len(events) == 1
    assert events[0]["event_type"] == SandboxEventType.PROCESS_SPAWN.value
    assert events[0]["suspicious"] is False


def test_unix_domain_socket_is_not_reported_as_network_egress():
    assert observe("artifact-7", 'connect(3, {sa_family=AF_UNIX, sun_path="/run/service.sock"}, 110) = 0') == []
