# Development log — ATT&CK upgrade

Foundation: CyberShield AI Reset. Preserved three LLM agents, one optional LangGraph reflection, one question field, no sample logs, no custom manager and no response execution.

Changed RAG from technique-only excerpts to technique cards enriched by official STIX relationships. Kept one semantic vector index. Added tactic/parent hierarchy, historical procedure references, detection strategies, analytics, data components and log channels, mitigations. Context is bounded; full selected reference details are rendered separately. Reviewer selects up to two candidate technique IDs with a forgiving output convention. Missing/invalid mapping does not abort an otherwise useful report. Frontend has four result tabs and an agent monitor. If the run fails, completed draft output remains visible and is labeled unreviewed.

Decisions: keep the default model and existing dependency ranges; pin the existing ATT&CK version 20.1 for reproducibility; no additional agent or framework. No enterprise ATT&CK coverage matrix or inferred incident sequence. Procedure excerpts are historical references only. Model references are limited and not guaranteed correct.

Verification: see TEST_RESULTS.txt. Offline fixture tests are not integration tests. Actual MITRE download, semantic embeddings, provider calls and browser deployment need Colab verification. No production readiness claim.

## Final SOC dashboard update
Preserved the successful ATT&CK version, three agents, original model, pinned MITRE data, RAG and LangGraph. Shortened prompts and added fixed reviewer headings, a default summary, official visual hierarchy, platform filters, collapsed procedure/draft detail, workflow and architecture controls, session follow-ups, and Markdown export. A failure clears prior visible report and export; a rejected follow-up retains the previous accepted session for retry. Increased token limit to 1800 to reduce truncation risk. No extra agents, model provider or Tavily.

Verification: 12 local tests passed and 1 was skipped (LangGraph unavailable locally). Gradio 6.5.1 construction and direct callback tests passed. Real model, RAG downloads, graph runtime and public Colab browser rendering require user verification for this updated version.

## Optional live research update
Based on SOC Final, preserved the three agents, LangGraph, MITRE RAG, model and dashboard. Added a single optional read-only Tavily search, up to three allowlisted results, one call per graph run, source labels, injection-pattern screening, failure fallback, source tab, monitoring and export. Default off to preserve quota/privacy and existing behavior. The actual web search API and live model integration remain to be verified in Colab. The existing model may still misinterpret excerpts; ID validation is not semantic fact checking.


## Final MITRE Threat Map update
- Preserved the SOC Research notebook, all three agents, prompts, RAG, model, LangGraph, Tavily, and dependency list.
- Replaced linear hierarchy HTML with grouped branching nodes and official detection/mitigation links. Added a top button that selects the existing MITRE tab.
- The map clears on failed cases and is labeled candidate classification, not attack chronology. No new LLM calls.
- Added three local tests covering shared branches, candidate-only filtering, incomplete review, direct technique handling, escaped labels, unsafe links, current-case updates and button callback. Actual results: 19 passed, 1 skipped (LangGraph not installed).
- Previous user screenshots showed a reviewed DoS question with three completed agents; Tavily was unchecked. New version live Groq/Tavily, full LangGraph runtime and deployed browser rendering still need Colab verification. No changes to security rules or API keys.
