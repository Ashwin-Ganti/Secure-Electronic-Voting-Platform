"""SEC-20 — Single lightweight backup worker; no web-process background jobs."""

from contextlib import contextmanager
import os
import stat
import time

from .recovery import (
    RecoveryError, backup_directory, create_recovery_set, positive_backup_setting,
    prune_recovery_sets,
)


@contextmanager
def worker_lock():
    """Use an OS-released lock, so crashes do not leave stale PID ownership.

    Keep the lock file in place: unlinking it permits different workers to lock
    different inodes. Both native Windows and Docker's Linux support this path.
    """
    try:
        root = backup_directory()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(root / ".worker.lock",
                             os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        raise RecoveryError("Backup worker storage is unavailable.") from None
    with os.fdopen(descriptor, "r+b") as stream:
        try:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise RecoveryError("Backup worker lock must be a regular file.")
            if os.name == "nt":
                import msvcrt
                if os.fstat(stream.fileno()).st_size == 0:
                    stream.write(b"0")
                    stream.flush()
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RecoveryError("Backup worker lock unavailable; another worker may already be running.") from None
        # Closing the descriptor releases the lock on normal exit and on crash.
        yield


def run_backup_worker(stop, report, *, once=False):
    """Take an immediate backup, then repeat at start-to-start intervals.

    stop is a threading.Event (injectable in tests). Failures are reported safely
    and retried at the next interval, without pruning existing recovery points.
    SIGTERM can interrupt the interval wait; a running bounded backup finishes
    before exit. No replay of missed intervals or overlapping backup operations.
    """
    interval = positive_backup_setting("BACKUP_INTERVAL_SECONDS")
    positive_backup_setting("BACKUP_RETENTION_COUNT")
    with worker_lock():
        while not stop.is_set():
            started = time.monotonic()
            try:
                manifest = create_recovery_set()
            except RecoveryError as error:
                report(f"backup_failed: {error}")
                if once:
                    raise
            else:
                identifier = manifest["recovery_id"]
                report(f"backup_created: {identifier}")
                try:
                    removed = prune_recovery_sets(identifier)
                except RecoveryError as error:
                    report(f"retention_failed: {error}")
                    if once:
                        raise
                else:
                    report(f"retention_completed: pruned={len(removed)}")
            if once:
                return
            stop.wait(max(0, interval - (time.monotonic() - started)))
