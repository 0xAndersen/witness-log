"""Private file writes: the one way this package replaces a file.

Through 0.7.2 several writers created ``<path>.tmp`` (or a name built from
the PID) with a plain ``open``, which follows a symlink someone planted
under that predictable name and writes through it, with the process's
umask. :func:`write_private` creates the temporary file with
``tempfile.mkstemp`` in the destination's own directory instead: an
unpredictable name, ``O_CREAT | O_EXCL`` (a planted symlink or file makes
the create fail rather than be followed; ``O_NOFOLLOW`` too where the
platform has it) and mode 0600, then fsyncs it and renames it over the
destination. A rename replaces a symlink at the destination; it never
writes through it.
"""

from __future__ import annotations

import os
import tempfile
from typing import Union

__all__ = ["write_private", "safe_cwd"]


def write_private(path: Union[str, "os.PathLike[str]"], data: Union[bytes, str], *, fsync: bool = True) -> None:
    """Atomically replace ``path`` with ``data`` (``str`` is written as
    UTF-8), mode 0600. Raises ``OSError``; the temporary file is removed
    on failure."""
    path = os.fspath(path)
    if isinstance(data, str):
        data = data.encode("utf-8")
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if fsync:
                os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def safe_cwd(private_dir: str) -> str:
    """A working directory for a child Python process that no other user
    can write and that is not the caller's project: ``/`` on POSIX,
    ``private_dir`` (a directory only this user can write, such as the
    socket's or the journal's) elsewhere. ``python -m`` puts its working
    directory first on ``sys.path`` (before Python 3.11, or without
    ``PYTHONSAFEPATH``), so a ``json.py`` or ``tempfile.py`` there would
    run inside the child."""
    if os.name == "posix":
        return "/"
    return os.path.abspath(private_dir)
