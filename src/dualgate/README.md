# Kernel map

Start with [cli.py](cli.py) for commands or [mcp_server.py](mcp_server.py) for MCP. Both use [orchestrator.py](orchestrator.py).

| Responsibility | Files to inspect |
| --- | --- |
| Routing, plans and rules | [router](router.py), [adapters](adapters/README.md), [extensions](extensions.py), [policy](policy.py) |
| Review packets and replies | [reviewer](reviewer.py), [protocol](review_protocol.py), [schemas](schemas/README.md), [backends](backends/README.md) |
| Task state, leases and budgets | [state](state.py), [scheduler](scheduler.py), [governance](governance.py) |
| Evidence and sign-off | [validation](validation.py), [contracts](contracts.py), [review history](review_commit.py) |
| Admission, decisions and maintenance | [admission](admission.py), [recovery](recovery.py), [installation](installation.py), [trials](trials.py) |
| Host events and initialization | [hosts](hosts/README.md) |

Trace both the happy path and the interrupted path before changing stored evidence. Run the [offline tests](../../tests/README.md). Keep domain policy in the trusted embedding application.
