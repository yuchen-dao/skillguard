# Local assessment documentation form

`resolve_skill_for_task` local selected records and local alternatives, together
with local `inspect_skill` results, now expose an additive `documentation_form`
field for already-assessed packages. The fixed labels are:

- `knowledge_reference`: a documentation-only assessed package, without a
  counted closed fenced block in its main document.
- `example_reference`: a documentation-only assessed package with one or more
  counted closed fenced blocks in its main document. This is an observable
  example-bearing form, not proof those examples are executable or correct.
- `bundled_implementation`: the assessment found bundled Python or shell
  scripts. This describes static artifacts only, not successful execution.
- `not_determined`: insufficient evidence for this form distinction or the
  existing quality/review requirements are not satisfied.

The label describes form, not task-fit, safety, publisher identity, or execution.
It is computed separately from the existing A/B/C/D grade, substance score,
ranking, admission and manifest integrity rules. A reference with no matching
existing assessment or an online metadata-only result gains neither admission
nor a positive form label. No new external lookup or execution is performed.
Reported feedback remains separate from execution verification. Existing
`decision.execution` and local inspection `execution_evidence` meanings are
unchanged.
