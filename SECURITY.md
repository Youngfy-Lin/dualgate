# Security policy

## What leaves the workspace

DualGate builds review packets from the task, plan, acceptance criteria and scoped evidence. A final review can contain source files or diffs, validation summaries, previous findings and responses. Inspect every shard at `preview_path` before approval.

- The default policy rejects common secret formats, personal home paths, email addresses, some private URLs and credential-bearing URLs in outbound text. Public URLs are permitted unless `block_public_urls` is enabled. The runtime policy is stricter than the public source audit for examples.
- Narrow the write scope. Private state, environment files, key files and configured sensitive paths are blocked when building review packets. Defaults include `secrets/`, `credentials/`, `data/raw/` and `internal/`. Preserve default entries when overriding prefix lists. Put private regexes in the ignored local configuration.
- Filters can miss encoded content, identifiers and confidential business data. Review the actual packet, prompts and responses. Withhold approval if anything is unexpected.

## Live approval

The local `authorize` command requires a terminal. It shows the grant and asks for the first 12 characters of the preview hash. The grant binds recipient, purpose, exact scope, exact fields, stage and content fingerprints, and the recorded source of approval. Use a short non-sensitive description for `--user-source`.

The MCP server has no approval tool. It can send an already approved packet. A changed model, HTTP endpoint or packet requires a fresh preview and grant. Earlier live grants without explicit confirmation must be renewed. Recheck targets even when retrying an interrupted review. An approval can cover several shards and retries of the same packet.

HTTP recipients include the model, origin and a SHA-256 fingerprint of the full endpoint. Use a trusted HTTPS endpoint and a dedicated key. Plain HTTP is allowed only for loopback. Redirects and embedded URL credentials are rejected. Avoid confidential paths or query strings. Check the configured URL locally against the intended provider.

CLI recipients identify the backend and model. Inspect the installed executable, account, provider settings and environment separately. CLI reviewers run in temporary directories with restricted arguments. DualGate cannot attest to the service or model behind an external executable.

## Local trust and validation

Use DualGate only with trusted projects, host integrations and local programs. Host hooks, worker roles and file checks depend on cooperating processes. A process with your account privileges can change state, invoke Python directly or access files outside the workflow. Use OS isolation for untrusted code.

Validation and DAG verification launch direct commands with a reduced environment. Shell wrappers and pipelines are unsupported. MCP validation and configured defaults require recognized test runners. Explicit local CLI commands can run other programs. Review commands and test code before execution. Test runners can still read local files and use the network. Code tasks require a positive verified test count for formal validation. A precheck cannot substitute for it.

Keep `.dualgate/`, `.dualgate.local.toml` and any custom runs directory private. Task data can include absolute paths, original files, prompts, grants, output summaries and provider identifiers. Check ignore rules and existing tracked files before use. Review logs and diagnostics before sharing. The [release checks](CONTRIBUTING.md#maintainer-release-checks) describe the separate history audit.

If migrating older private runs, back them up privately. Unknown phase names are rejected. Recreate the task if its phase or evidence cannot be verified. The current phase for a reviewed task awaiting acceptance is `AWAIT_SIGNOFF`.

## Reporting a vulnerability

Use the repository's private vulnerability reporting channel under GitHub **Security** when available. Otherwise request a private contact from a maintainer without posting sensitive details. Include the affected version, platform, expected behavior and a minimal synthetic reproduction. Omit credentials, private packets, real identities and raw task directories. Revoke exposed credentials promptly.
