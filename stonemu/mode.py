"""Strict (default) and explicitly audited compatibility modes."""
from __future__ import annotations

from .errors import ArtifactError

STRICT = "strict"
COMPAT = "compat"
MODES = frozenset((STRICT, COMPAT))


def resolve_mode(environment=None) -> str:
    """Read the optional environment.mode value; missing means strict."""
    if environment is None:
        return STRICT
    if not isinstance(environment, dict):
        raise ArtifactError("environment must be a mapping")
    value = environment.get("mode", STRICT)
    if not isinstance(value, str) or value not in MODES:
        raise ArtifactError("mode must be 'strict' or 'compat'")
    return value
