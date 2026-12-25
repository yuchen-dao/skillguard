# P5 document-only outcome evidence

A successful task reported by a user is useful feedback, not evidence that a documentation-only package has passed executable verification. The existing `record_skill_outcome` flow retains reported positive feedback for managed local documentation, while leaving its static quality and score unchanged. Existing manifest-bound positive ledger entries for those documents are handled the same way on a fresh scan. Negative outcome behavior remains unchanged.

Documentation-only items in quarantine do not become permanent library packages solely because a task was reported successful. Explicit import and existing coverage, static review, integrity, and minimum-tier checks remain necessary. Existing complete-fetch and review checks still run before this additional restriction.

This change adds no new knowledge tier, automatic admission, or execution claim. It does not change static grading thresholds, existing script-package feedback behavior, or manifest matching. The public execution evidence remains `not_observed` for user-reported feedback.
