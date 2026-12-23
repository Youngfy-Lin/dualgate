# Recovery and upgrade rehearsals

These beta APIs support isolated rehearsals. Record the source revision and verify the installed package version with `dualgate --version`. Keep the controller, runtime versions, adapters and the task ledger in separate locations.

## Human decisions

Use `dualgate explain TASK` before acting. A remaining total budget does not imply a remaining plan or final review. Request one additional review, then use the resulting request ID for a separate interactive grant. Stage and total limits are independent. A repeated grant has no effect and is rejected.

```text
dualgate request-extension TASK --kind plan --reason "The amended evidence needs another plan review"
dualgate grant-extension TASK --request-id REQUEST --reason "I checked the remaining budget and the amended evidence"
```

A recovery action binds the task, logical goal, current version and proposed change. The second locked read must match the confirmed snapshot. The shared register retains the decision and original review. Re-evaluation requires complete recorded shard results and performs a local replay. An external call with an unknown outcome must be reconciled first. An ordinary dispute requires explicit evidence. Safety, data protection, missing evidence, inherited references and P0 issues cannot be dismissed with this mechanism. Supersession requires a fresh child with the original ledger and inherited blockers. Retirement closes a task without granting acceptance.

Writes are atomic per file. A crash between the shared register and the task or audit write requires reconciliation before proceeding. Do not retry an external request merely because the process exited.

## Interrupted reviews

Review, recovery and sign-off share an admission check across tasks on the same ledger. A cancelled process can leave a request in an unknown state. Preserve its receipt, reservation and packet fingerprint. Establish what happened before reconciling an uncertain call. Lack of a response does not show that the provider never received it.

There is one narrow repair for a *completed* review. The Python function `dualgate.review_commit.repair_completed(gate, barrier, ticket, confirm=...)` runs during an exclusive drain. It requires a single dead writer, a journaled clean multi-shard final PASS, matching cached responses, unchanged work awaiting sign-off, valid checks and consistent ledger history. It rejects uncertain dispatches.

The operator sees the proposed missing writes. After explicit confirmation the function checks the evidence again, appends only missing history, settles only an outstanding reservation and removes the completed ticket. It leaves the system draining and the task awaiting human sign-off. No review request is sent. Inspect the ledger before resuming. This API assumes trusted local storage and atomic single-file writes.

## Extensions and trials

Pass a trusted DomainPolicy object to Orchestrator. Supply trusted_config to prevent a workspace configuration from selecting profiles. Classification, paths, review policy, checklists, mandatory validator definitions and signoff are checked by the embedding and kernel APIs. The policy must be installed by a trusted operator. Never import a policy from an unreviewed workspace. PriorWork carries an approved historical identity and usage. Existing counters are preserved and operational ceilings are the smaller of prior and current limits. It never transfers live authorization.

TrialStore requires human confirmation for a separate directory outside the project and ledger. It records drafts and bounded comparisons. A proposal requires a current approved plan and a second confirmation, and returns a diff for a scoped worker. It cannot apply a proposal. The store provides no general-purpose process sandbox.

## Maintenance

VersionManager.create initializes a fresh rehearsal directory. Source bytes must be authenticated by the caller before prepare. The managed launcher permits probe, help and version diagnostics only. The caller supplies a compatibility probe and the Admission control for the same ledger. Preflight runs before draining. The controller checks leases, uncertain calls, installed inventories and a byte-verified ledger backup before replacing active.json. The new generation opens only after the health check succeeds.

The read-only pre-commit gate participates in drain without advancing the work counter. New work, unknown dispatch, state drift, outstanding leases, incompatible schemas and interrupted writes require inspection. Preserve both installations, the proposed change, receipts and the current ledger. Never restore an older ledger over new charges. A dead in-flight entry blocks the switch until resolved. The beta provides no automatic crash repair, arbitrary schema conversion or production activation command.
