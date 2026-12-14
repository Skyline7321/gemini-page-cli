"""Session state for cli-anything-chrome (cross-platform Windows & POSIX).

State lives in one JSON file (overridable with env CHROME_CLI_STATE).
Writes are atomic (tmp file + os.replace) and guarded by an exclusive
cross-platform file lock (msvcrt on Windows, fcntl on POSIX) so concurrent
CLI invocations cannot corrupt state.
"""
from contextlib import contextmanager
import json
import os
import sys
import tempfile
import time

if os.name == "nt":
    import msvcrt
else:
    import fcntl


def default_data_dir():
    """Return a platform-appropriate directory for state and default profile."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "cli-anything-chrome")
    return os.path.join(os.path.expanduser("~"), ".cli-anything-chrome")


def default_profile_dir():
    env_profile = os.environ.get("CHROME_CLI_PROFILE")
    if env_profile:
        return env_profile
    return os.path.join(default_data_dir(), "profile")


def default_port():
    raw = os.environ.get("CHROME_CLI_PORT")
    if raw:
        try:
            return int(raw)
        except ValueError:
            pass
    return 9222


def default_state():
    return {
        "port": default_port(),
        "profile": default_profile_dir(),
        "pid": None,
        "managed": False,
        "active_target": None,
        "lite": False,
    }


# Snapshot kept for backwards-compatible callers/tests.
DEFAULT_STATE = default_state()


def state_path():
    env_state = os.environ.get("CHROME_CLI_STATE")
    if env_state:
        return env_state
    return os.path.join(default_data_dir(), "state.json")


@contextmanager
def _exclusive_file_lock(lock_path, timeout=10.0):
    """Acquire an exclusive lock on lock_path across Windows and POSIX."""
    directory = os.path.dirname(os.path.abspath(lock_path)) or "."
    os.makedirs(directory, exist_ok=True)
    with open(lock_path, "a+b") as lock_file:
        if os.name == "nt":
            # Ensure file has at least 1 byte so byte-range locking is consistent.
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"0")
                lock_file.flush()
            deadline = time.monotonic() + timeout
            locked = False
            while True:
                try:
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"timed out waiting for lock: {lock_path}")
                    time.sleep(0.05)
            try:
                yield
            finally:
                if locked:
                    try:
                        lock_file.seek(0)
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
        else:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _atomic_replace(src, dst, retries=5):
    """Replace dst with src, retrying brief Windows sharing violations."""
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if os.name != "nt" or attempt == retries - 1:
                raise
            time.sleep(0.05 * (attempt + 1))


def load_state():
    path = state_path()
    base = default_state()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return base
        base.update(data)
        return base
    except (OSError, ValueError):
        return base


def save_state(state):
    path = os.path.abspath(state_path())
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    lock_path = path + ".lock"
    with _exclusive_file_lock(lock_path):
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2, ensure_ascii=False)
            _atomic_replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
