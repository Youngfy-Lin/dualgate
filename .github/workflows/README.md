# CI workflow

[ci.yml](ci.yml) runs on pull requests to `main` and pushes to `main`. Each job runs the public audit, Python tests and a wheel installation check. The matrix covers Python 3.10–3.13 on Linux, Windows and macOS.

Use the [local checks](../../CONTRIBUTING.md#before-a-pull-request) to reproduce failures. Keep the matrix free of provider credentials, private filters and paid review calls.
