# DualGate

DualGate coordinates an implementation agent and an independent reviewer. For level 2 and 3 tasks it records a plan review before implementation, checks local validation against the current files, then requires a final review and explicit sign-off. The CLI, host hooks and stdio MCP server share the same local task state.

- Define a write scope and acceptance criteria. Reviewers check off the files they examined. Changes to an approved plan or reviewed files can require a new review.
- Inspect the exact packet before sending. Large reviews can use diffs or multiple shards under a single approval. Review budgets apply across attempts.
- Route requests, recognize pauses and check nine-section plans in English, Chinese and Japanese. Text files use UTF-8.
- Coordinate workers through scoped leases and a dependency graph. See the [security boundaries](SECURITY.md) before using a live reviewer.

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

## Install and explore the CLI

In your Python environment, install the project in editable mode. Building the package requires setuptools 77.0.3 or later.

```sh
python -m pip install -e .
dualgate --version
python -B -m dualgate --help
python -B -m dualgate route --text "Implement a token bucket" --scope limiter.py
python -B -m dualgate profile list
python -B -m dualgate profile show standard
```

The installation also exposes the `dualgate` command. To run from a checkout without installation, set `PYTHONPATH` in the current shell before using `python -B -m dualgate`. Use `export PYTHONPATH="$PWD/src"` in Bash or `$env:PYTHONPATH = (Resolve-Path ./src).Path` in PowerShell.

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

Preview the proposed files and ignore warnings inside your target project. Remove `--dry-run` only after checking the output.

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

```sh
python -B scripts/audit_public_release.py --root .
python -B -m unittest discover -s tests -v
```

[Contributing](CONTRIBUTING.md) covers portable fixtures, PR checks and the separate maintainer audit. Report suspected vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability).

## License

DualGate is released under the [MIT License](LICENSE).
