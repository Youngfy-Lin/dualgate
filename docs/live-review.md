# Review the limiter with a live backend

This walkthrough uses PowerShell from the repository root. Install DualGate or set `PYTHONPATH` as shown in the [README](../README.md). Authenticate the backend and check the selected model first. The example uses `standard`. You can substitute another configured profile at `begin`.

The two `--send` commands transmit data to the selected provider and can incur charges. Run one block at a time. Stop on errors or an unexpected phase. For a fully local run use the [offline demo](../examples/limiter/demo.py).

To practice with a draft first, see [From a draft to a local preview](plans.md). The steps below start a new task using the completed example. In PowerShell, keep piped input and output in UTF-8 when using multilingual text.

## Prepare the task

Use a new temporary project so that its task state stays outside the checkout. The sample inputs live in [examples/limiter](../examples/limiter/README.md).

```powershell
$sample = (Resolve-Path ./examples/limiter).Path
$project = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
Push-Location $project.FullName
$task = ("Implement a token bucket" | python -B -m dualgate --profile standard begin --type code --level 2 --scope limiter.py,test_limiter.py | ConvertFrom-Json).task_id
Get-Content -Raw -Encoding UTF8 "$sample/plan.md" | python -B -m dualgate write-plan $task
Get-Content -Raw -Encoding UTF8 "$sample/ac.json" | python -B -m dualgate set-ac $task
```

## Inspect and approve the plan

```powershell
$plan = python -B -m dualgate plan-review $task --preview-only | ConvertFrom-Json
$plan | Format-List recipient,scope,fields,preview_sha256
Get-Content -Raw -Encoding UTF8 -LiteralPath $plan.preview_path
```

Read the full packet and check the recipient, including the endpoint fingerprint for HTTP. If you approve, run `authorize` from a terminal. Compare the grant with your preview and type the first 12 characters of `preview_sha256` at the prompt. The source string records your decision. It cannot authorize the packet on its own.

```powershell
python -B -m dualgate authorize $task --stage plan --fingerprint $plan.preview_sha256 --scope ($plan.scope -join ',') --fields ($plan.fields -join ',') --user-source "Maintainer reviewed the plan packet"
```

Only send after successful approval.

```powershell
python -B -m dualgate plan-review $task --send $plan.preview_sha256
```

## Implement and validate

Continue when the phase is `READY`. Copy the implementation and tests into the project and run the suite. Inspect the result for `PASS` and three runner-verified tests.

```powershell
Copy-Item "$sample/limiter.py","$sample/test_limiter.py" -Destination .
python -B -m dualgate validate $task --cmd "python -B -m unittest discover -s . -v"
```

## Review the deliverables

```powershell
$final = python -B -m dualgate final-review $task --preview-only | ConvertFrom-Json
$final | Format-List recipient,scope,fields,preview_sha256
Get-Content -Raw -Encoding UTF8 -LiteralPath $final.preview_path
```

Inspect every shard. Use the final preview's own scope and fields. Confirm in the terminal only if the data and recipient are correct.

```powershell
python -B -m dualgate authorize $task --stage final --fingerprint $final.preview_sha256 --scope ($final.scope -join ',') --fields ($final.fields -join ',') --user-source "Maintainer reviewed the final packet"
```

After successful approval, send and check the resulting phase.

```powershell
python -B -m dualgate final-review $task --send $final.preview_sha256
$status = python -B -m dualgate status $task | ConvertFrom-Json
$status | Format-List phase,snapshot,validation_status,next_action
Get-Content -Raw -Encoding UTF8 "$sample/signoff.txt"
```

If the approved plan changes, return to plan review. If files change after the final review, a `STALE` result requires fresh validation and a new final review. If the review requests changes, follow `next_action` and resolve outstanding issues. Revalidate changes and repeat the affected preview and approval steps. Use the sample ledger only if both acceptance statements match the actual evidence and the task is in `AWAIT_SIGNOFF`.

```powershell
Get-Content -Raw -Encoding UTF8 "$sample/signoff.txt" | python -B -m dualgate accept $task --snapshot $status.snapshot
Pop-Location
```

The expected final phase is `DONE`. Your temporary project at `$project.FullName` contains the private run history. Retain or remove it according to your local policy.
