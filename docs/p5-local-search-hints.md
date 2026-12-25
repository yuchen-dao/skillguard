# Optional local documentation preferences

The MCP `resolve_skill_for_task` tool now accepts an optional `search_hints` array in **explicitly offline** calls, for example:

```json
{
  "task": "Excel workbook formatting",
  "search_hints": ["monthly worksheet", "sales tables"],
  "enable_online_search": false
}
```

The ordinary task and keywords still drive the original retrieval. Once the shortlist is formed and every returned brief has independently passed existing checks, bounded hints can break near-ties among the leading same-tier A/B documentation-only matches in explicitly mounted local extra directories. They look only at local assessed names; they do not introduce candidates, modify scores, or change the minimum grade, required entities, document integrity, brief gates or review outcomes. Original relevance scores remain visible, so a tied group can appear in a different order while its scores stay the same. Managed library packages and mixed or non-document packages are outside this preference scope.

Use short English phrases (at most five, four words per phrase, 64 characters per item, 256 total ASCII bytes). Omitted, malformed, or unrelated hints do not provide preferences. Nonempty hints require online search to be explicitly disabled; online-enabled calls are rejected rather than sending any hint elsewhere. Hints are not concatenated to keywords, sent to a model, supplied to offline snapshot search or persisted as input. The response has no raw hint field; existing audited names/documentation are still returned as usual. Do not provide private values or credentials.

This is a local-only preference, **not** online recall expansion or a new quality-admission path. No new runtime dependency is required.
