# Host integration

[core.py](core.py) makes shared hook decisions. [antigravity.py](antigravity.py) and [claude_code.py](claude_code.py) translate lifecycle events. [codex_git.py](codex_git.py) checks whether active tasks block a Git commit. [installer.py](installer.py) generates host scaffolding.

Check [host tests](../../../tests/test_hosts_mcp_release.py) and use `dualgate init --host all --target . --dry-run` in a disposable project. Installation, host trust and authorization for a review are separate steps.
