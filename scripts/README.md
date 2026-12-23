# Release checks

Run these from the checkout root. Both scripts are development tools and the installed package has no runtime dependency on them.

- [audit_public_release.py](audit_public_release.py) checks public file contents and paths. Use `--root . --snapshot` on a clean candidate to include ignored files. Keep maintainer terms outside the checkout.
- [check_wheel.py](check_wheel.py) builds a temporary wheel and inspects its metadata, schemas, license, entry points and plan templates in a fresh environment. Use `--offline` with the local build backend installed.

See [maintainer checks](../CONTRIBUTING.md#maintainer-release-checks) for history auditing. Never print private matches in public logs.
