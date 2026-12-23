# Structured P1 review

Review protocol 2.3 is opt-in. In an existing profile section in `dualgate.toml`, set the review protocol before creating a task.

```toml
[profiles.standard]
review_protocol = "2.3"
```

The task retains its chosen protocol. Profile changes affect future tasks. Records without a protocol keep the 2.2 format and their original plan digest. The new protocol participates in the plan digest for 2.3 tasks. Preview the packet and authorize the exact outbound material as usual. Check `review_protocol` in task status.

## Reviewer response

The [2.3 schema](../src/dualgate/schemas/review_verdict_2_3.schema.json) requires all fields in the [2.2 schema](../src/dualgate/schemas/review_verdict.schema.json) plus a `p1_resolutions` array. Return an empty list when no prior P1 can be assessed on this shard. Use the exact open issue ID and the stage-specific 64-character lowercase SHA-256 value shown in the closing checklist. This example shows one entry with a synthetic digest.

```json
{
  "issue_id": "P1-7",
  "priority": "P1",
  "stage": "plan",
  "resolution": "resolved",
  "version_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "evidence": "Section 3 includes the empty input case.",
  "verification": "Compared the empty result with AC1."
}
```

- Use `resolved`, `unresolved` or `insufficient_evidence`. Each issue can appear once per response. Include concrete evidence and describe the check. Reserve `confirmed_p0` for the separate P0 process.
- For plan review use the plan and acceptance binding. For final review use the deliverable digest. The packet fingerprint used for dispatch authorization is a separate value.
- A resolution can close an open P1 on a changed version. Omitting an issue from all shards carries it forward. A summary, a response by the author or a lower priority finding cannot close it.
- Shards can confirm the same issue independently. Inconsistent outcomes, unknown issues, mismatched stages or versions, and claims that conflict with reported findings prevent approval. Every shard must acknowledge its required files.
- A malformed reply or a response in the wrong format fails review. Inspect the current task, review ledger and remaining budget before requesting another attempt. No automatic protocol downgrade occurs.

The review log retains the protocol, reviewed version, preview fingerprint and disposition sources. These records support later inspection. The runner checks structure and consistency. Independent review and human sign-off remain necessary to assess whether the cited evidence is correct.

Protocol 2.3 leaves the acceptance format, P0 confirmation rules, approval requirements and review quotas unchanged.
