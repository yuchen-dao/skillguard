# P6: match explicitly requested checklists among already eligible local documents

The public offline resolver has an optional presentation-format preference: an
explicit affirmative English or Chinese checklist request can prefer a
checklist-shaped mounted local document among otherwise near-equal, same-tier
matches. The preferred list must already be present in the allowed brief.
This addresses a small relevance gap without changing score computation or
candidate admission. It reuses the existing local document near-tie ordering,
so it cannot enlarge the shortlist, skip the original task's entity/relevance
requirements, modify the quality grade, bypass review/integrity checks,
fetch extra data, or call a model. Explicit valid `search_hints` retain
precedence. No new input option is needed; the preference is inactive unless
online search is explicitly disabled. Negative checklist requests and tasks
that do not expressly ask for a checklist retain existing ordering.

Example: two locally mounted B-rated Excel workbook formatting references
have nearly identical relevance scores; one includes a bullet checklist and
one discusses the same checks in overview prose. For `Excel workbook formatting
核对清单`, both must independently meet the existing requirements. The actual
checklist may now be preferred even if its relevance score is marginally
lower. The unchanged relevance scores remain visible, and alternatives are
still available. This is an output-format relevance signal, not evidence that
any checklist is correct, authoritative, or safe to execute. No remote or
unreviewed package is promoted, and no new `B_knowledge` admission mechanism
is introduced. If the shortlist contains no independently eligible match,
there is nothing for this preference to reorder. Low-budget briefs may not
retain a checklist, in which case the preference cannot be earned.
