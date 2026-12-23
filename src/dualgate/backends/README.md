# Reviewer backends

[base.py](base.py) defines the backend contract and subprocess helpers. The [registry](__init__.py) selects [Codex CLI](codex_cli.py), [Claude CLI](claude_cli.py) or the [HTTP backend](http_api.py).

Preserve recipient binding and the distinction between a request that never left and a result that remains unknown. Use [offline backend tests](../../../tests/test_backends_cli.py) with synthetic replies. A live invocation requires separate user approval.
