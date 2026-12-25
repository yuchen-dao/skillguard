# Synthetic retrieval funnel (P2-B)

This evaluation-only observer runs the existing frozen fixture replay through
its public JSON-RPC entry point. It does not change the product, ranking, grade,
review, fetch checks, provider, or public result. No actual network, model or
skill execution is used. The mock arm remains a deterministic toy planner.

Run from repository root (use the same offline/temporary-home containment used
for the original replay):

```sh
python benchmarks/run_retrieval_funnel.py --split dev --mode both --output /tmp/funnel-dev.jsonl
```

The output path must be new. `--split holdout` is reserved for a separate,
independent review; do not tune against its report. Each row contains fixture
IDs, finite assessment states, and public decision/ranking metrics, never
raw skill bodies or unreviewed error text. The gold labels are compared only
after the actual call, not provided to the transport, assessor or ranker.

Stage observations on expected positive identities:

* `registered_or_search_metadata`: local fixture is registered for the replay,
  or the actual simulated repository Search response includes the target.
* `body_returned_or_registered`: local fixture is materialized, or the
  target's Markdown bytes were successfully returned by the replay transport.
  This does **not** establish complete package inventory or coverage.
* `assessment_observed`: an actual assessment returned for a known identity.
* `assessment_ab_without_review`: an observed assessment reports A/B and an
  explicitly empty review-reasons list. This is an intrinsic assessment
  observation, **not** final eligibility, a permission, safety validation,
  or proof of complete fetch. A C/D classification alone does not establish
  maliciousness.
* `ranker_shortlist`: the real ranker's returned shortlist contains the target.
* `discovery_shortlist_or_local_ranker`: the target appears in the external
  discovery method's final shortlist, or the local ranker's returned shortlist.
  This is still before the public resolver's final decisions.
* `public_eligible_at_5`, `public_correct_top1`: the existing frozen scorer's
  hit-at-five and top-one outcomes, including expected identity, allowed tier,
  allowed brief, and for Top1 the existing eligible-brief review condition.

Stages are independent observations and not necessarily a mathematically
nested funnel. The reported `first_missing` is the first unobserved stage,
not a proven causal explanation. `public_top1_with_prior_observation_gap`
flags cases where observation coverage needs scrutiny. A local warm check is
excluded from diagnostic observations. Positive stage denominators are
separate from infrastructure and expected abstention cases.

`selection_search_state` preserves the independent dimensions of a returned
selection and a reported search limitation. In particular a correct audited
brief may coexist with `fetch_incomplete` elsewhere in the search; the report
never rewrites that availability value or claims overall completeness.

## Aggregate explicit-entity evidence (P3-D)

After a **complete offline Dev two-arm replay** (not Holdout), diagnose a
specific question: did an expected fixture with an observed A/B, explicitly
empty review list also satisfy the current QueryPlan against its complete
canonical fixture text, label and description?

```sh
python benchmarks/analyze_dev_entity_evidence.py --replay /tmp/funnel-dev.jsonl --output /tmp/dev-entity-summary.json
```

The analyzer validates the replay's frozen data hashes, complete Dev case/mode
coverage, metadata and finite assessment states. It emits only aggregate mode
and track counts; no task queries, missing terms, document names, contents or
case IDs. It observes expected A/B evidence after the replay, and distinguishes
plans with explicit entities from plans lacking them. Nonpositive tasks are
not counted in the positive denominators. `missed_explicit_fixture_match_not_shortlisted`
is a useful category to investigate ordinary ranking quality independently of
cases whose fixture evidence did not meet the existing explicit-entity plan.

This is an evaluation-only evidence check, not a reconstruction of all actual
ranker gates or their causality. Passing the fixture text check does not prove
review, complete inventory, trust, availability, actual eligibility or success.
Failing it does not prove the gold label or document is intrinsically bad;
it shows the distinction between the synthetic label and the existing plan.
The analyzer does not change any runtime decisions, selection, or policy.
