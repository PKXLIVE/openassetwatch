"""Bound a test's memory so an unbounded allocation fails instead of exhausting the host.

``address_space_limit`` lowers the process's address-space limit to its current
size plus a margin for the duration of a block, so an allocation proportional to
corrupt data raises ``MemoryError`` in the test rather than consuming the
machine. It needs Linux (``resource`` and ``/proc``); elsewhere the test is
skipped.
"""

from __future__ import annotations

import contextlib
import unittest
from collections.abc import Iterator
from typing import ContextManager

MARGIN = 512 * 2**20
# A counter this large would need gigabytes if it were materialised; smaller
# ones cost at most tens of megabytes and run without the limit, on any platform.
GUARDED_FROM = 2**31 - 1


def guard_for(count: int) -> ContextManager[None]:
    """The address-space limit for a count that could exhaust memory, otherwise nothing."""

    return address_space_limit() if count >= GUARDED_FROM else contextlib.nullcontext()


def _current_address_space() -> int:
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("VmSize:"):
                return int(line.split()[1]) * 1024
    raise OSError("VmSize not reported")


@contextlib.contextmanager
def address_space_limit(margin: int = MARGIN) -> Iterator[None]:
    try:
        import resource

        size = _current_address_space()
    except (ImportError, OSError) as error:
        raise unittest.SkipTest(f"address-space limit unavailable: {error}") from error
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    # Only ever lower the limit: never above an existing soft or hard limit.
    limit = min([size + margin] + [value for value in (soft, hard) if value != resource.RLIM_INFINITY])
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
