"""DualGate: deterministic multi-platform dual-agent review gate and orchestrator."""
from __future__ import annotations

from .config import (
    BudgetConfig, DualGateConfig, ProfileConfig, SecurityConfig,
    active_profile_config, load_config, recipient_id, save_active_profile,
)
from .policy import SecurityViolationError

__version__ = "2.0.0b1"
__all__ = [
    "__version__", "BudgetConfig", "DualGateConfig", "ProfileConfig", "SecurityConfig",
    "SecurityViolationError", "active_profile_config", "load_config", "recipient_id", "save_active_profile",
]
