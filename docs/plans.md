# From a draft to a local preview

Install DualGate using the [README](../README.md#install-and-explore-the-cli). Run the commands below in Bash from the repository root. They prepare an isolated copy of the limiter example and stop at a local preview. No API key or running reviewer is required.

## Create a draft

```bash
sample="$PWD/examples/limiter"
project=$(mktemp -d)
cd "$project" || exit 1
dualgate scaffold-plan --lang en > draft.md
```

Use `zh` for Chinese or `ja` for Japanese. The new directory keeps the shell redirection from overwriting an existing draft. In PowerShell, use `dualgate scaffold-plan --lang en | Set-Content -Encoding utf8 draft.md` in a new directory.

Keep the headings and replace each entire `[[dualgate:…]]` prompt with project-specific text. The nine sections cover the goal, scope, non-goals, current status, technical plan, risks, acceptance criteria, verification methods and rollback plan. See the [completed plan](../examples/limiter/plan.md). Handwritten plans can keep their existing supported headings. Ordinary TODO notes and multilingual text are allowed. Checking the structure cannot establish that a plan is accurate.

## Prepare the example

This example uses the completed limiter plan and its matching acceptance criteria. Your draft stays in `draft.md`. For your own task, update the goal, scope and criteria together and submit the completed draft instead of the sample.

```bash
task=$(printf '%s\n' 'Implement a token bucket' | dualgate --profile standard begin --type code --level 2 --scope limiter.py,test_limiter.py | python -c 'import json, sys; print(json.load(sys.stdin)["task_id"])')
dualgate write-plan "$task" < "$sample/plan.md"
dualgate set-ac "$task" < "$sample/ac.json"
dualgate plan-review "$task" --preview-only
```

Check `preview_path`, `recipient`, `fields`, `scope` and `preview_sha256`. Open the file at `preview_path` to inspect the exact material. Keep the directory and its private state local. At this point there is no approval to send and no permission to begin edits.

## Continue only after review

Use the [live walkthrough](live-review.md) to see the interactive approval steps for both reviews. An MCP client can prepare a preview and request a send with a valid grant. Only the local interactive CLI can authorize it. A change to the packet or recipient requires a fresh preview and approval.

- A plan that still has prompts is rejected before submission. Replace the markers for the listed sections and try again.
- If a change to the plan puts the task in `REPLAN`, review the revised plan before editing.
- If an edit after final review puts it in `STALE`, rerun validation and final review. An earlier snapshot cannot sign off on the changed file.
