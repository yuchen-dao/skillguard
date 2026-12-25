# P4-B: explicit OpenAI-compatible query adapter (not full Mode 1)

The optional standard-library adapter implements the existing
`SemanticProvider.suggest_query` protocol. It only proposes one ordinary,
short documentation search phrase. No tool calls or package content are
provided. It is neither a safety auditor nor an admission decision-maker.
The stock CLI, MCP and existing local and online routing stay unchanged;
merely setting environment variables never initiates a network request.
A trusted host can create the provider and explicitly invoke it on an
ordinary user-approved documentation query.

## Configuration

Configuration is disabled unless `SKILLGUARD_OPENAI_ENABLED=1`. The host may
instead construct an `OpenAIProviderConfig` explicitly in code. Set the
following environment variables in the host environment:

- `SKILLGUARD_OPENAI_ENABLED`: exactly `1`.
- `SKILLGUARD_OPENAI_ENDPOINT`: full HTTPS Chat Completions endpoint,
  ending in `/chat/completions`, without URL credentials, query or fragment.
- `SKILLGUARD_OPENAI_MODEL`: the model name supported by the chosen provider.
- `SKILLGUARD_OPENAI_API_KEY`: the provider credential. Keep this outside
  project files and logs; do not paste or store it in the skill library.

`OpenAIQueryProvider.from_env()` validates configuration but does not make a
network request. A provider call is an explicit transmission of the task and
its structured query hints to the configured service. Check that this
destination is trusted, use an ordinary documentation task, and do not send
private or sensitive task text. The endpoint is not obtained from a skill,
a model response, or an MCP tool parameter.

Example of a host explicitly invoking one ordinary query (requires a configured,
authorized endpoint; not executed in cloud testing):

```python
from skillguard.openai_provider import OpenAIQueryProvider
from skillguard.semantic_provider import SemanticQueryRequest

provider = OpenAIQueryProvider.from_env()
if provider is not None:
    result = provider.plan_query(SemanticQueryRequest(
        task="Summarize monthly sales in a table",
        keywords=("monthly",),
        required_entities=("pandas",),
        alternatives=(("table", "report"),),
        primary_anchor="pandas",
        max_probe_bytes=80,
        deadline_ms=700,
    ))
    print(result.state, result.usage_kind,
          result.input_tokens, result.output_tokens)
```

## Boundary and limitations

- No new runtime dependency. HTTPS uses the standard certificate verification,
  does not follow redirects, and does not retry. Response and request sizes
  are bounded; the only accepted reply is a short typed phrase or abstention.
  The request ID binds a reply to this call; it is not a claim that model
  behavior is inherently secure. Tool results and candidate content are not
  forwarded.
- Caller waiting is bounded by the cooperative planning deadline, capped at
  700 ms. A DNS lookup or in-flight socket operation may outlive caller
  waiting; the adapter drops late results and allows only one outstanding
  worker per instance. Requests cannot be forcibly cancelled once sent, and
  timed-out requests may have incurred provider charges.
- The protocol output cap is a request parameter, not a provider-independent
  token-budget guarantee. `plan_query()` exposes provider-reported input and
  output tokens when both are valid integers; otherwise it reports
  `not_measured`. The existing public planner projection remains unchanged
  and does not claim actual token measurements. The existing planner can
  cache accepted hints in memory; this direct adapter does not cache requests.
- An endpoint may reject the chosen standard Chat Completions request shape.
  The adapter fails closed to a no-hint response. It does not automatically
  fall back to another service or another model.
- No assertion of 500–2500 total tokens, 3.5 s P95, quality/recall,
  content review, real provider compatibility or true Mode 1 effectiveness.
  Only injected, inert mock transport tests have been executed. Real model
  and Windows runs remain user-side acceptance work.
