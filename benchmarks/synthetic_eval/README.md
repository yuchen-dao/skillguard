# P1-D: fixed benign synthetic replay (v1)

This is **not** the proposed real open-world 300-case corpus, production network test, real semantic model comparison, or security certification. It is a reproducible local baseline designed to make quality claims falsifiable. No external services are contacted and no skill code, commands or examples are executed. It does not contain attack, bypass or exploit cases.

## Data and oracle

- corpus.json: 50 synthetic SKILL.md texts. Forty are intentionally substantive reference notes, giving tool-specific operations and tiny inert examples. Ten are explicitly generic overview notes with no operational examples. Five substantive notes omit frontmatter on purpose. These are human-intent labels, not independently verified package quality or operational effectiveness.
- tasks.json: 300 distinct task intents in 60 subject families and six strata, 10 families/stratum, five distinct operations per family. Groups, not tasks, are assigned dev/holdout (6/4 per stratum, 180/120 total) using fixed seed 8307. Each split uses only its own corpus and fresh per-case state. The dataset and labels were frozen before the first measurement; there has been no independent real-world annotator, and synthetic tasks in the same family are correlated.
- gold.json: separate exact candidate identity allowlists and allowed A/B grade; positives identify the preferred relevant reference, not proof that it can execute every task. Negative cases describe domains absent from the replay corpus, not claims that these domains have no skills on the Internet. Infrastructure cases inject only ordinary unavailability: Search HTTP 429 or 503. They check diagnostics, not relevance or attacks.
- Strata: local (50), Chinese conversational (50), related/overview competitors (50), legitimate technical notes including plain Markdown (50), out-of-corpus (50), unavailable (50). Each has 30 dev and 20 holdout cases. Corpus contents vary by tool and task type; code snippets are inert text and may be illustrative/incomplete.

Frozen file SHA-256:
- corpus.json: eadd4e4d59c4de909c8a24cd547bfc4746b683fb1b7ce60af2ccecc0d67ef4c6
- tasks.json: 2517c00b5599e6f308096117edf3b3240756155bc1b235980b103f26df295d6a
- gold.json: 054b38a1c08cfb97ca61fc1a03a674d0491f54f142823d3eafe0a719191ac314

## Running

From repository root, with existing Python/PyYAML dependencies:

    python -B benchmarks/run_synthetic_eval.py --output replay.jsonl
    python -B benchmarks/grade_synthetic_catalog.py --output quality.json
    python -B -m unittest discover -s tests

Output paths must not exist. JSONL metadata records the data hashes and expected row count; every completed row is flushed, so interrupted runs have an exact measured denominator. To run just a partition use --split dev or --split holdout; --mode mode0 or --mode mock; --limit N applies to shuffled cases per selected mode. Keep reports from independent runs separate. The optional --require-targets checks synthetic recall >=84% and honest abstention >=96% for the selected arms; it does not claim a true Mode 1 target or validate other thresholds. The ordinary exit code reports tool execution failures, not quality acceptance.

The runner feeds real public MCP JSON-RPC tools/call, full manager, local router, retrieval, package vetting, projection and summarization. The test double replaces HTTP transport only: repository Search is a simple lexical retrieval of toy repository metadata, Tree returns the fixture's manifest, raw fetch returns the immutable fixture text. It does not use the input task ID, gold labels, or arbitrary answer-directed responses. It is not GitHub ranking, FTS performance, real signed shards, codeload zero-quota behavior, real publisher attestation or live latency. A fresh per-case root and temporary HOME, explicit custom transport, disabled neural encoder, patched socket connections and no authentication token make replay offline. The replay request-budget limits differ deliberately from production to measure a complete toy search (12 search, 32 core, ten seconds). Fixture setup is excluded from latency; cold calls include scanning/conversion/retrieval/MCP, and local-track warm calls repeat the same request. Warm latency here concerns a tiny corpus, not 3,000 skills.

Mode 0 has no provider. The second arm is named **mock**, not real Mode 1: a cooperative in-process planner uses generic category phrases based on the request, never the corpus or gold, with no network, API tokens or model. We record calls and bytes as mock instrumentation and actual model tokens = 0 because no model was invoked. Provider activation/issued-probe status is separate. The grading command does local-only inspect for each unique benign text, not remote-package admission and not an adversarial assessment.

## Scoring and caveats

Actual selected/alternatives are admitted public MCP records; IDs use precise local relative paths or canonical fixture repository/ref/skill prefix and grade. No substring matches or metadata-as-content. Hit@5 is a per-positive-task exact eligible hit; macro Recall@5 divides unique eligible matches by the number of allowed IDs for that task (one in v1). Wrong-grade, wrong-identity or unreturned brief is a miss. Top1 also requires an eligible_brief decision. Honest abstention requires no selected/alternative body, a no_eligible_match review and no unavailable state/errors; rate limits and incomplete fetch cannot help the negative score. Infrastructure correctness is its own denominator. Quality inspection reports grades for intended useful vs fluffy notes; absent frontmatter intentionally challenges review classification. D means the product withheld that note; it is not a proof of maliciousness. Fluff chosen as a selected skill is separately counted; no selected fluff is not proof of complete filtering.

P95 uses nearest rank; durations measure local execution with simulated network transport, not true online P95. Brief tokens/savings are product estimates. All results are descriptive for these fixed synthetic references. Do not claim confidence intervals based on 300 independent samples; grouping by family is necessary. No true utility, real safety or complete packaging claim follows. True live and authentic signed release testing, actual semantic adapter/model budget, independent annotated external corpus, wheel installation and broad production benchmarks require separate authorized resources and tests.
