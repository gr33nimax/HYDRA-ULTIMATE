"""Legacy module entrypoint for systemd units installed by HYDRA <= 2.5.3."""
from __future__ import annotations

if __name__ == "__main__":
    from importlib import import_module

    import_module("hydra.entrypoints.subscription_server").main()
