# Changelog

## 1.1.0

DualGate now prints a complete set of plan headings and prompts in English, Chinese or Japanese. Use `dualgate scaffold-plan` in any directory, fill in the prompts and submit the plan with separate acceptance criteria. The CLI and MCP server identify unfinished sections before a review can be sent.

- **Portability.** Windows private files declare their owner at creation. On POSIX, reads use the same system directory aliases for the workspace and target. Checks for changed paths and unexpected owners remain in place.
- **Installation.** `dualgate --version` and `python -m dualgate --version` report the package version. CI checks the console entry point, templates, license and review schema from an installed wheel on Windows, Linux and macOS.
- **Compatibility.** The runtime still uses the Python 3.10+ standard library. Existing handwritten plans remain supported. The review protocol stays at 2.2 and the acceptance format stays at 2.0.

## Looking ahead

The 1.1.x series will prioritize reproducible installation and host compatibility reports. More host setup examples, localized guides and additional acceptance criteria examples are candidates for 1.2. Feedback on first-time setup will guide the order.
