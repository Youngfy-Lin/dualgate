# Task adapters

[TaskAdapter](__init__.py) defines task labels, default criteria, validation choices and stage-specific checklists. Call `collect_domain_context(root, paths, stage="plan")` before implementation and supply `stage="final"` for the deliverable review.

Use [extensions.py](../extensions.py) for trusted domain restrictions. Verify checklist selection with [test_review_integrity.py](../../../tests/test_review_integrity.py).
