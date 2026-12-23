# Changelog

## 2.0.0-beta.1

The Python distribution and CLI report `2.0.0b1`. This prerelease targets Python 3.10+ and keeps the standard-library runtime.

### Migration

- **Breaking API change.** `TaskAdapter.collect_domain_context` now requires the keyword-only `stage` argument. Update callers and overrides to handle `"plan"` and `"final"`.
- Back up the ledger and test a separate installation. Sign-off checks both review histories against their shared ledger. Incomplete records need reconciliation, and older validation evidence may need to be regenerated.

### Recovery and integrations

- If concurrent creation of a POSIX lock reports a missing file, retry once on the same pinned directory. The second open requires an existing regular file and refuses symlinks.
- Review operations that share a logical task exclude concurrent review and recovery. An interrupted dispatch with an unknown outcome blocks retries until reconciled.
- The [maintenance API](docs/recovery-and-upgrades.md) can finish recording a verified, completed multi-part final review after a writer dies. It checks the journal, cached shard results and receipts before making changes. It does not send another request or sign off.
- Human decisions, limited budget extensions and task succession preserve history. Trusted domain policies supply classification, checklists and validators. Isolated trials produce proposals for review.
- Side-by-side upgrade and rollback rehearsals check compatibility, ledger backups and active writers before switching generations.

### Review and validation

- New tasks can opt into review protocol 2.3 with structured P1 evidence. Existing tasks keep their original protocol and plan bindings. See [structured review](docs/structured-review.md).
- Reviewers can confirm an individual P1 in Chinese with “已闭环”. A standalone statement that no P0/P1 issues remain provides no evidence on its own. Explicit unresolved findings still carry forward.
- Final review and acceptance recheck the plan, acceptance criteria, deliverable snapshot, mandatory checks and runner counts. Run formal validation again if earlier records lack evidence.
- JSON escaping counts toward lossless shard limits. The Antigravity adapter accepts nested tool calls and rejects conflicting fields before a tool runs.
- Status, the progress board and host reminders distinguish stage limits from the shared review budget. An exhausted stage no longer prompts repeated submissions.

## 1.1.0

DualGate now prints a complete set of plan headings and prompts in English, Chinese or Japanese. Use `dualgate scaffold-plan` in any directory, fill in the prompts and submit the plan with separate acceptance criteria. The CLI and MCP server identify unfinished sections before a review can be sent.

- **Portability.** Windows private files declare their owner at creation. On POSIX, reads use the same system directory aliases for the workspace and target. Checks for changed paths and unexpected owners remain in place.
- **Installation.** `dualgate --version` and `python -m dualgate --version` report the package version. CI checks the console entry point, templates, license and review schema from an installed wheel on Windows, Linux and macOS.
- **Compatibility.** The runtime still uses the Python 3.10+ standard library. Existing handwritten plans remain supported. The review protocol stays at 2.2 and the acceptance format stays at 2.0.
