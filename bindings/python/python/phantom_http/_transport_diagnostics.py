"""Opt-in TLS key logs and QUIC qlog files for a client's connections."""

import asyncio
import os
from dataclasses import dataclass, field
from typing import TypeAlias

from . import _native
from ._errors import _call

_Path: TypeAlias = str | os.PathLike[str]
_MAXIMUM_QUEUE_LINES = 65536
_MAXIMUM_PATH_BYTES = 65536


def _path(value: _Path, name: str) -> str:
    try:
        path = os.fspath(value)
    except Exception:
        raise TypeError(f"{name} must be a string or PathLike[str]") from None
    if type(path) is not str:
        raise TypeError(f"{name} must resolve to str")
    if len(path) > _MAXIMUM_PATH_BYTES:
        raise ValueError(f"{name} exceeds {_MAXIMUM_PATH_BYTES} UTF-8 bytes")
    if not path or "\x00" in path:
        raise ValueError(f"{name} must be a nonempty path without NUL")
    try:
        size = len(path.encode("utf-8"))
    except UnicodeError:
        raise ValueError(f"{name} must be valid UTF-8") from None
    if size > _MAXIMUM_PATH_BYTES:
        raise ValueError(f"{name} exceeds {_MAXIMUM_PATH_BYTES} UTF-8 bytes")
    return path


@dataclass(frozen=True, kw_only=True)
class TransportDiagnostics:
    """Enable a bounded TLS key-log queue, QUIC qlog files, or both.

    key_log_capacity is the maximum number of pending NSS lines. qlog_dir
    selects an existing directory for one qlog file per new QUIC connection.
    QUIC setup fails if the file cannot be created. The caller manages qlog
    retention. Both settings default to disabled.
    """

    key_log_capacity: int | None = None
    qlog_dir: _Path | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        if self.key_log_capacity is not None:
            if type(self.key_log_capacity) is not int:
                raise TypeError("key_log_capacity must be an integer")
            if not 1 <= self.key_log_capacity <= _MAXIMUM_QUEUE_LINES:
                raise ValueError(
                    f"key_log_capacity must be between 1 and {_MAXIMUM_QUEUE_LINES}"
                )
        if self.qlog_dir is not None:
            object.__setattr__(self, "qlog_dir", _path(self.qlog_dir, "qlog_dir"))


class TlsKeyLog:
    """Drain the client's TLS 1.3 secrets to an explicit NSS key-log file.

    Forks share the queue. These secrets can decrypt captured traffic.
    """

    def __init__(self, native: "_native.NativeTlsKeyLog") -> None:
        self._native = native

    @property
    def dropped_line_count(self) -> int:
        """Count malformed or unsupported lines and lines dropped at capacity."""
        return self._native.dropped_line_count

    def write_pending(self, path: _Path) -> int:
        """Append queued lines and return the number written.

        If opening fails, the queue is untouched. If a write fails, the line
        being written is consumed and later lines stay queued.
        """
        return _call(self._native.write_pending, _path(path, "path"))

    async def awrite_pending(self, path: _Path) -> int:
        """Append in a worker thread. Cancelling the await leaves it running."""
        selected = _path(path, "path")
        return await asyncio.to_thread(_call, self._native.write_pending, selected)
