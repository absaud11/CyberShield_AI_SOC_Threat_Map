# Instructor demonstration and defense

**Opening:** CyberShield is an AI-driven SOC investigation assistant. A junior analyst can ask a normal security question, and the system returns potential threats, detection guidance, mitigation references and next steps. It does not operate on live endpoints.

**Demonstration:** Enter a question about repeated failed passwords. Show Threat Assessment, MITRE ATT&CK hierarchy, Detection & Investigation, Response & Mitigation and Agent Monitor. Then ask an unseen question about an unfamiliar scheduled task. Show an empty input and a prompt-injection test. Use actual output, not promised technique IDs. Show Reflection in the test suite if it does not occur naturally. Explain that a retry improves reference search, not evidence collection.

**Why three agents?** Separate understanding, investigation and review. All three use the configured real LLM in live mode. LangGraph handles routing instead of a custom manager.

**Why RAG?** The model does not need to memorize all MITRE content. Semantic search retrieves relevant technique cards; official STIX relationships supply the supporting detection and mitigation details. Python renders source links directly. A retrieved card is not proof of an attack.

**Why not a matrix?** This app investigates individual questions, not enterprise coverage. The tactic/technique/sub-technique hierarchy is more useful for the current scope.

**Security:** validate input, screen common injection patterns, isolate instructions, restrict retrieval, validate selected technique IDs, and never execute response actions. These mechanisms reduce risk but do not guarantee semantic correctness.

**Requirements:** Problem and target users (README); three specialized agents; LangGraph workflow and conditional Reflection; real external knowledge retrieval; guardrails; monitoring; automated normal/invalid/failure/attack tests; diagrams and GitHub-ready code. Live testing and repository submission require student verification. Explain AI assistance honestly.

## Final demo order
1. Ask: A user downloaded an unknown file. Start at Summary. Explain candidate vs confirmed attack.
2. Open View Workflow and Architecture; explain the three agents and RAG.
3. Open MITRE, expand historical examples, and change Detection Engineering platform.
4. Follow up: The user opened the file and Defender displayed a warning. Explain that this is still reported information.
5. Export the reviewed report. Check Agent Monitor for actual stage durations and reference IDs.
6. Test an empty question and an injection phrase. Show offline tests separately from actual live results.

## Tavily demonstration
Explain: MITRE RAG gives structured ATT&CK references; optional Tavily provides public advisory excerpts. The same Investigation Agent uses both, and the same Reviewer checks the result. Web sources are not incident evidence. Show the checkbox, Live Research source links and Agent Monitor. A search failure does not block the core workflow. The key is stored in Colab Secrets; no action is executed.


## Explain the two diagrams
Agent Workflow shows how LangGraph runs Triage, Investigation and Reviewer. MITRE Threat Map shows classification of possible adversary behavior. The LLM selects candidate IDs; Python renders existing official relationships. It is not an observed attack timeline and does not require a fourth agent. Tavily is optional public research; the MITRE RAG works without it. Demonstrate the map using two different questions, then open a source link.
