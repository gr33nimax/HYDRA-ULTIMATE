"""Reusable transaction registration helpers for stateful operations."""
from __future__ import annotations

from collections.abc import Callable

from hydra.core.apply_transaction import ApplyTransaction


Rollback = Callable[[], object]


def state_transaction(
    restore_state: Rollback,
    restore_config: Rollback,
) -> ApplyTransaction:
    """Create the canonical state/config rollback skeleton.

    Lifecycle operations register plugin rollbacks between ``restore_state``
    (priority 20) and ``restore_config`` (priority 100) so plugin hooks observe
    the restored ``AppState`` before configuration is re-applied. Pre-state
    rollbacks (< 20) still run first if explicitly requested.
    """
    transaction = ApplyTransaction()
    transaction.advance("apply")
    transaction.add_rollback("application state", restore_state, priority=20)
    transaction.add_rollback("restored configuration", restore_config, priority=100)
    return transaction


def persisted_state_transaction(
    restore_and_save: Callable[[], None],
    apply_restored: Callable[[], bool],
    last_apply_error: Callable[[], str],
) -> ApplyTransaction:
    """Create a state transaction that restores persisted state and reapplies config."""

    def _reapply() -> None:
        if not apply_restored():
            detail = last_apply_error() or "restored configuration apply failed"
            raise RuntimeError(detail)

    return state_transaction(restore_and_save, _reapply)
