"""Windows counterpart of the POSIX owned process group used by the fixture runners.

The child starts suspended, joins a kill-on-close job object and only then
runs, so every descendant it starts belongs to the job. Closing the job ends
the child and all descendants, including ones left behind after it exits.
Output is copied by reader threads under one size bound.
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from typing import Callable, Mapping, Sequence

CREATE_SUSPENDED = 0x00000004
CREATE_NEW_PROCESS_GROUP = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9


class OwnedChildError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    kernel32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    return kernel32


def _resume(process_handle: int) -> None:
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    if ntdll.NtResumeProcess(process_handle) != 0:
        raise OwnedChildError("child_resume_failed")


def run_owned(
    argv: Sequence[str], *, cwd=None, env: Mapping[str, str], timeout_s: float,
    max_output_size_bytes: int, merge_stderr: bool = False,
    alive: Callable[[], bool] | None = None, heartbeat_s: float = 3.0,
) -> int:
    """Run argv with its whole process tree owned; return the child's exit code."""
    if sys.platform != "win32":
        raise OwnedChildError("windows_only")
    kernel32 = _kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise OwnedChildError("job_create_failed")
    child = None
    try:
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(limits), ctypes.sizeof(limits),
        ):
            raise OwnedChildError("job_configure_failed")
        child = subprocess.Popen(
            [str(argument) for argument in argv], cwd=cwd, env=dict(env),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            creationflags=CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP,
        )
        if not kernel32.AssignProcessToJobObject(job, int(child._handle)):
            raise OwnedChildError("job_assign_failed")
        _resume(int(child._handle))

        lock = threading.Lock()
        state = {"size": 0, "over": False}

        def copy(stream, destination):
            while True:
                block = stream.read1(64 * 1024)
                if not block:
                    return
                with lock:
                    state["size"] += len(block)
                    if state["size"] > max_output_size_bytes:
                        state["over"] = True
                        return
                    destination.write(block)
                    destination.flush()

        streams = [(child.stdout, sys.stdout.buffer)]
        if not merge_stderr:
            streams.append((child.stderr, sys.stderr.buffer))
        readers = [threading.Thread(target=copy, args=pair, daemon=True) for pair in streams]
        for reader in readers:
            reader.start()
        deadline = time.monotonic() + timeout_s
        next_heartbeat = time.monotonic() + heartbeat_s
        while child.poll() is None:
            if state["over"]:
                raise OwnedChildError("child_output_limit")
            if time.monotonic() >= deadline:
                raise OwnedChildError("child_timeout")
            if alive is not None and time.monotonic() >= next_heartbeat:
                if not alive():
                    raise OwnedChildError("fixture_stopped")
                next_heartbeat = time.monotonic() + heartbeat_s
            time.sleep(0.05)
        # The child is done; end any descendant it left so the pipes close.
        kernel32.TerminateJobObject(job, 1)
        for reader in readers:
            reader.join(timeout=10)
            if reader.is_alive():
                raise OwnedChildError("child_output_cleanup_failed")
        if state["over"]:
            raise OwnedChildError("child_output_limit")
        return child.returncode
    finally:
        kernel32.TerminateJobObject(job, 1)
        kernel32.CloseHandle(job)
        if child is not None:
            if child.poll() is None:
                # Only reachable when the child never joined the job.
                child.kill()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise OwnedChildError("child_cleanup_failed") from None
            for stream in (child.stdout, child.stderr):
                if stream is not None:
                    stream.close()
