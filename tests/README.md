# Offline test suite

Run `python -B -m unittest discover -s tests -v` from the repository root. Use temporary workspaces, synthetic replies and local fixtures.

- For review decisions and state, start with [review integrity](test_review_integrity.py), [structured review](test_structured_review.py) and [recovery](test_recovery.py).
- For interruptions and upgrades, see [admission](test_admission.py) and [installation](test_installation.py).
- For trusted extensions and isolation, see [policies](test_extensions.py) and [trials](test_trials.py).
- For integrations, start with [host and MCP tests](test_hosts_mcp_release.py) and [backend tests](test_backends_cli.py).

[Packaging checks](../scripts/README.md) run separately. Keep live accounts and external review calls out of this suite.
