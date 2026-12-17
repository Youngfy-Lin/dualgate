# Contributing to DualGate

## Development guidelines

1. Keep the runtime compatible with Python 3.10+ and the standard library. Exercise changes to locks, paths, subprocesses and host hooks on both Windows and POSIX where possible.
2. Preserve the two review gates. Keep packet contents inspectable, honor model locks and require explicit authorization before live dispatch. Add offline regression tests for changed behavior.
3. Use clear English for shared code comments, primary documentation, prompts and schema descriptions. UTF-8 terms and samples in other languages are welcome in routing tables, tests and translations. Write readable text directly. Use Unicode escapes when a test specifically exercises escaping.
4. Keep personal data, local state, credentials, private terms and real machine paths out of contributions. Use synthetic fixtures, reserved example domains such as `example.org` and generic paths such as `/home/dev/app`. A normal Git author address is accepted by PR checks. Choose a GitHub privacy address before committing if you want to keep your email private.

## Before a pull request

From the repository root, run the same public checks as [CI](.github/workflows/ci.yml).

```sh
python -B scripts/audit_public_release.py --root .
python -B -m unittest discover -s tests -v
python -B scripts/check_wheel.py
```

The wheel check uses a temporary build directory and a fresh virtual environment. It requires pip and venv. Use `python -B scripts/check_wheel.py --offline` with setuptools 77.0.3 or later already installed to avoid downloading build tools.

The public audit checks the working copies of tracked files and untracked files visible to Git. It skips ignored local files. It does not inspect a separate staged version, commit identities or history. Review the actual changes you intend to submit. A directory without Git metadata is scanned as a snapshot.

The audit checks for common credentials, personal home paths, email literals, generated files and unsafe filesystem entries. Use UTF-8 text up to 8 MiB. PNG and JPEG illustrations up to 2 MiB are allowed under `docs/` and `assets/`. Review pixels and strip private metadata before inclusion. The script checks the signature and readable bytes only.

Include the reason for the change, affected platforms and test results in your PR. Keep logs and screenshots free of private values. Use [private security reporting](SECURITY.md#reporting-a-vulnerability) for suspected leaks.

## Maintainer release checks

Run these steps locally on a trusted checkout. Never pass private terms to a pull request, its workflows or a public log.

- For a separate release candidate, run `python -B scripts/audit_public_release.py --root ../release-candidate --snapshot`. This includes ignored files and skips the root `.git` entry. Check the exact directory you intend to ship.
- For a repository with complete history, store one private literal per line in a nonempty UTF-8 file **outside** the checkout. Use personal IDs, local project names and private path fragments. Matching is case-insensitive. Keep real secrets out of this file.

```sh
python -B scripts/audit_public_release.py --root . --strict-maintainer --terms-file ../private-terms.txt
```

Strict mode adds checks across commits reachable from all local refs, including author and committer identities, messages, historical paths and previous file contents. A missing policy file, a shallow checkout or a failed Git query fails the check. Add `--require-noreply` only if the release requires GitHub privacy addresses for both commit roles and any repository-local Git email setting.

Inspect original attribution and the license when preparing a new snapshot. A clean working directory alone cannot establish that older commits are safe to publish.
