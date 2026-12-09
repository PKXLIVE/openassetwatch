"""The error a deterministic evaluation raises when its scope exceeds a fixed bound.

It is a ``ValueError`` so existing callers keep their behavior. Finding
obligation recovery treats only this error (and an explicit permanent
obligation error) as permanent: an evaluation that exceeded a bound fails
the same way until its scope or the bound changes, whereas any other error
is retried.
"""

from __future__ import annotations


class EvaluationLimitExceeded(ValueError):
    """A deterministic evaluation's scope exceeded a fixed bound."""
