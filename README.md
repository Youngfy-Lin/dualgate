# DualGate

**v2.0.0-beta.1** · Python package `2.0.0b1` · Python 3.10+ · MIT

DualGate helps teams using coding agents agree on a plan before editing and sign off on the files that passed validation. The implementation agent and an independent reviewer work from the same scope and acceptance criteria. A person checks what will leave the workspace at each review.

**Start locally** with the [offline demo](#try-it-offline). To create your own plan, [install the CLI](#install-and-explore-the-cli) and [print a draft](#draft-a-plan). See the [Beta 1 changes](CHANGELOG.md) and [security boundaries](SECURITY.md).

## Upgrading from 1.x

Install this beta in a separate environment. Test an existing workflow on a copy of its state before changing the installation that owns the live ledger. Keep a backup and stop writers before changing versions. Never roll a ledger back over a review charge.

- **Adapter API change.** Callers and overrides of `TaskAdapter.collect_domain_context` must supply the keyword-only `stage`. Use `stage="plan"` for the proposed work and `stage="final"` for the deliverables. The two checklists can differ.
- **Existing records.** Review protocol 2.2 remains the default. Opt new tasks into [protocol 2.3](docs/structured-review.md) for version-bound P1 evidence. The package version and review protocol evolve independently.
- **Recovery.** Run `dualgate explain TASK` before retrying a review. Read [recovery and upgrade rehearsals](docs/recovery-and-upgrades.md) for uncertain dispatches, constrained human decisions and the limits of the maintenance API.

For a source tour, start with the [package map](src/dualgate/README.md), [offline tests](tests/README.md) and [release checks](scripts/README.md).

## Try it offline

Use Python 3.10 or later from the repository root. The runtime and these examples use only the standard library.

```sh
python -B examples/limiter/demo.py
```

The [demo](examples/limiter/demo.py) starts a temporary workspace, loads a [plan](examples/limiter/plan.md) and [acceptance criteria](examples/limiter/ac.json), copies in a [token bucket](examples/limiter/limiter.py), runs its [tests](examples/limiter/test_limiter.py) and records a [sample sign-off](examples/limiter/signoff.txt). Both reviewer verdicts are simulated. The demo needs no account, service or API key and removes its temporary state on exit.

```text
plan review (simulated) -> READY
local unit tests -> PASS
final review (simulated) -> AWAIT_SIGNOFF
example sign-off -> DONE
```

## Choose a review level

```mermaid
flowchart TD
    R{Route the request}
    R -->|L0| Q[Answer without creating a task]
    R -->|L1| D[Edit ordinary documentation]
    D --> V[Validate locally and sign off]
    R -->|L2 or L3| P[Plan and acceptance criteria]
    P --> A[Preview and authorize plan review]
    A -->|Approved| W[READY - edit within scope]
    W --> T[Run validation on current files]
    T --> F[Preview and authorize final review]
    F -->|Approved| S[AWAIT_SIGNOFF - verify evidence]
    S -->|Accept the snapshot| E[DONE]
    S -->|Files changed| T
```

| Level | Example request and scope | What happens |
| --- | --- | --- |
| L0 | Explain the token bucket | Answer directly, without a task. |
| L1 | Fix a typo in the documentation · `docs/usage.md` | Validate locally and sign off. Protected paths and high-impact changes can raise the level. |
| L2 | Implement a token bucket · `limiter.py` | Review the plan, implement, validate, review the result and accept the snapshot. |
| L3 | Implement a database migration · `migrate.py` | Flag the higher risk and follow both review stages. |

The table shows examples with default settings. `route` classifies a request without creating a task. The CLI, host hooks and stdio MCP server share local task state. Workers use scoped leases and a dependency graph.

For L2 and L3, changing the approved plan requires a new plan review. If you edit a reviewed file while waiting for sign-off, the task becomes `STALE`. Validate the new files and repeat the final review before accepting. Reviewers account for the files they examined. A single approval can cover multiple previewed shards, and review budgets apply across attempts.

Use `status` to inspect `review_budget` and `next_action`. A task with two plan reviews used out of two may still have two final reviews available. The remaining final reviews cannot fund another plan review. If the stage is exhausted, pause and request a human review of the existing record. If a review call is pending, check its outcome before using `reconcile`.

Formal validation applies to the exact plan, acceptance criteria and deliverable snapshot. Run validation again if status reports stale evidence. A recorded test count must agree with the successful runner checks.

The default review protocol is 2.2. See [structured P1 review](docs/structured-review.md) to opt new tasks into protocol 2.3 and verify closure against the exact reviewed version.

## Install and explore the CLI

From a checkout, run `python -m pip install .` in a Python 3.10+ environment. For development, use the editable install below. The build requires setuptools 77.0.3 or later. The runtime has no third-party Python dependencies.

```sh
python -m pip install -e .
dualgate --version
python -B -m dualgate --help
python -B -m dualgate route --text "Implement a token bucket" --scope limiter.py
python -B -m dualgate profile list
python -B -m dualgate profile show standard
```

Both version commands print `dualgate 2.0.0b1` for this checkout. The installation also exposes the `dualgate` command. To run from a checkout without installation, set `PYTHONPATH` in the current shell before using `python -B -m dualgate`. Use `export PYTHONPATH="$PWD/src"` in Bash or `$env:PYTHONPATH = (Resolve-Path ./src).Path` in PowerShell.

## Draft a plan

```sh
dualgate scaffold-plan
dualgate scaffold-plan --lang zh
dualgate scaffold-plan --lang ja
```

The default language is English. Each command prints nine UTF-8 Markdown sections to standard output. It works in an empty directory without configuration, task state, a reviewer or a network connection. Copy the output into your editor. Replace **each entire marker**, including its brackets, with your own content.

```text
[[dualgate:goal | Who needs this change and what should they be able to do?]]
```

For example, replace that line with “Allow short bursts while limiting sustained work to a fixed rate.” Save unfinished drafts locally. Both `write-plan` and the MCP tool `dualgate_write_plan` reject markers that remain in a submission. Supply the [acceptance criteria](examples/limiter/ac.json) separately via `set-ac`. See the [plan walkthrough](docs/plans.md) for a runnable example that stops before any external send.

## Configure a reviewer

Built-in profiles work without a configuration file. Choose a model your account can access before sending a live request. Review the workspace configuration and ignore `.dualgate/` and `.dualgate.local.toml` in every project that uses DualGate.

| Profiles | Backend | Live requirements |
| --- | --- | --- |
| `standard` (default), `fast`, `deep` | `codex-cli` | An authenticated `codex` executable on `PATH` |
| `claude-opus` | `claude-cli` | An authenticated `claude` executable on `PATH` |
| `http-ci` | `openai-http` | A dedicated API credential and a chat completions endpoint that supports structured output |

Copy selected settings from [dualgate.example.toml](dualgate.example.toml) to `dualgate.toml` for shared defaults. DualGate loads `.dualgate.local.toml` next, then reads `DUALGATE_PROFILE` and the active profile overrides `DUALGATE_BACKEND`, `DUALGATE_MODEL` and `DUALGATE_EFFORT`. Use `--profile` before a command to select a profile for a new task. Existing tasks keep their profile name.

```sh
python -B -m dualgate --profile standard health
python -B -m dualgate profile use standard
```

`profile use` writes the local file. Its `--project` option writes the shared file. `health --probe` additionally runs the backend startup checks. A successful check does not guarantee account access to a model.

- **HTTP** — Supply `DUALGATE_API_KEY` through the environment. `DUALGATE_API_BASE` takes the complete URL and defaults to `https://api.openai.com/v1/chat/completions`. Only this exact default can fall back to `OPENAI_API_KEY`. For a custom endpoint use a dedicated key. Set `api_key_env` and `api_base_env` to variable names if needed. Keep credential values out of TOML.
- **Model selection** — A strict lock disables fallback. For an unlocked profile, `DUALGATE_FALLBACK_MODEL` must name a configured `fallback_models` entry. Codex may also select a listed candidate from its local model cache before preview. Changing the target requires a new preview and approval. Free-form CLI `extra_args` are rejected for live reviews.
- **Content policy** — Put additional regexes in `[security].extra_secret_patterns` in the ignored local file. Set `block_public_urls = true` to block public URLs too. See [SECURITY.md](SECURITY.md) for the default checks and their limits.

## Run a live review

Follow the [PowerShell walkthrough](docs/live-review.md) for the same example with a real reviewer. A send may incur provider charges. Inspect the preview file, recipient, fields and scope separately at each gate. A person must run `authorize` in an interactive terminal. The MCP server can prepare a preview and submit an approved packet.

## Integrate a host

Preview the proposed files and check warnings about missing Git ignore rules in your target project. Remove `--dry-run` only after checking the output.

```sh
python -B -m dualgate init --host all --target . --dry-run
```

| `--host` | Integration |
| --- | --- |
| `antigravity` | Hooks, rules and a skill under `.agents/` |
| `claude-code` | `.claude/settings.json`, a skill, `CLAUDE.md` and `.mcp.json` |
| `codex` | `AGENTS.md`, `.codex/config.toml` and `.githooks/pre-commit` |

The installer reports missing ignores and leaves Git settings unchanged. The generated pre-commit hook requires `sh` and a `python` on `PATH` that can import DualGate. Check `git config --get core.hooksPath` and any existing hooks first. To opt into the generated directory, run `git config --local core.hooksPath .githooks` in that project, or integrate the check with the existing hook. For a standalone MCP client use `python -B -m dualgate mcp-serve` with the project as its working directory.

## Contribute

For repository navigation, start with the [source tree](src/README.md), [workflow guides](docs/README.md), [examples](examples/README.md) and [CI index](.github/INDEX.md).

```sh
python -B scripts/audit_public_release.py --root .
python -B -m unittest discover -s tests -v
python -B scripts/check_wheel.py
```

[Contributing](CONTRIBUTING.md) covers portable fixtures, PR checks and the separate maintainer audit. Report suspected vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability).

## License

DualGate is released under the [MIT License](LICENSE).
