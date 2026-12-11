"""Roja - a small, dependency-free policy gate for agent tools.

Public surface::

    from roja import Policy, load_policy, check, Ledger, TaintStore
"""

from __future__ import annotations

__version__ = "0.1.0"

from .engine import check
from .ledger import Ledger, verify
from .policy import Policy, PolicyError, lint_policy, load_policy
from .taint import TaintStore

__all__ = [
    "Ledger",
    "Policy",
    "PolicyError",
    "TaintStore",
    "__version__",
    "check",
    "lint_policy",
    "load_policy",
    "verify",
]
