# Editorial review for plain-text and knowledge documents

A missing script or code example is not, on its own, a useful editorial
assessment of a checklist, writing convention, or explanatory note. An
operator reviewing a local, known document can now request a separate
read-only structural characterization:

```text
skillguard review-document ./notes.md
skillguard review-document ./notes.md --json
```

This supports local UTF-8 `.md` and `.txt` files up to 128 KiB. It reports
observed dimensions such as scope, method, examples, verification,
limitations, and explanatory context, in English and Simplified Chinese
prose. Both headed and unheaded notes can produce useful observations.
Repetitious generic prose or short undeveloped notes may have insufficient
evidence for a recommendation; a useful brief note can still have low
observed coverage. The output gives review topics to inspect manually.

A successful JSON result has `status: reviewed`, a characterization,
observed dimensions, and suggested next review topics. All are fixed-label
editorial observations, never the document body. Empty, unavailable,
oversized, unsupported, or mixed code/prose documents return other status
values and exit status 2. Existing skill and model commands are unchanged.

**Scope:** structural signals are not factual validation, proof of safety,
trust, or task suitability. The command does not audit, authorize, import,
resolve, execute, or change a skill's A/B/C/D grade, nor does it alter the
normal admission threshold. Use the normal audited inspection workflow
separately. This command is operator-invoked only; it does not search,
send to a model, follow links, disclose text, or write cache/library state.
