# Personal learning guide

## Explain the project in one sentence
CyberShield is a defensive AI assistant that uses three agents and official MITRE knowledge to help a SOC analyst investigate a security question.

## Follow one question through the project
Example (not a test result): “Someone entered the wrong password ten times.”
1. Input guardrails check length and obvious injection patterns.
2. Triage receives the question and returns an initial interpretation: possibly password guessing or ordinary user error.
3. Investigation searches the vector index using the question and triage. It may retrieve Password Guessing (T1110.001). The associated tactic, parent technique, detection strategies, analytics, data components, mitigations and historical procedure references come from official STIX relationships.
4. The agent explains candidate threats and what logs to check. No event is invented.
5. Reviewer checks the analysis, decides whether another reference search is useful and chooses the supported candidate IDs. It returns a report and asks for missing facts. It can select no mapping.
6. Gradio presents the report and official reference details. The analyst decides what to do; nothing is executed.

## Key code to understand
- `reference(item)`: extracts MITRE's official ID, name and URL.
- `linked_techniques(bundle)`: MITRE uses STIX IDs internally. This function builds one card per technique by connecting the IDs. It does not use the LLM or decide what the attack is. `detects` links a detection strategy to a technique; `x_mitre_analytic_refs` links analytics; each analytic references data components and log sources. `mitigates` connects a mitigation; `uses` connects historical procedures; `subtechnique-of` links the parent. These are data relationships, not steps of an actual attack.
- `build_rag()`: downloads the official dataset, embeds technique descriptions and returns a retriever. Only technique descriptions are embedded; linked data rides in the metadata. No separate graph database.
- `compact_card()`: sends short excerpts rather than the entire MITRE dataset. It limits model token consumption. UI can show more linked references than the prompt receives.
- `self.llm.invoke(...)`: the real LLM performs reasoning for each agent. System instructions define the role; human message contains the untrusted question/reference data.
- `build_graph()`: LangGraph calls the agents in order, checks `route()` after the reviewer, and stops after the optional second search.
- `MAP:`: simple reviewer output contract. Python keeps only selected retrieved IDs; an absent line is not a fatal exception.
- `render_intelligence()`: renders official links and hierarchy from the selected data, never asks the model to generate URLs.
- `run_question()`: records the stages and catches errors without showing private provider details.

## ATT&CK terminology
Tactic = why the adversary acts. Technique = how. Sub-technique = a more specific method. Procedure = a documented instance of a technique in use. Detection strategy = approach to detecting a technique. Analytic = platform-specific detection idea. Data component and log source = telemetry to collect. Mitigation = reduce risk. A candidate technique is not evidence of compromise, and a historical procedure is not attribution.

## Test and verify
The automated fixture tests use artificial STIX objects and scripted LLM responses. They test Python behavior, not real inference accuracy. Run the optional Colab live check and inspect the actual results. Compare source links with the MITRE site. A model answer can still be wrong; check the evidence independently.

## New dashboard
The summary does not need another agent. The Reviewer writes a short report with seven headings. `report_sections()` separates the headings, and `summary_for()` displays the important sections. `severity_for()` reads only the explicit severity field. `hierarchy_for()` draws the official technique relationships; `render_intelligence()` filters by platform; neither calls the LLM. `report_download()` exports the reviewed report and official references.

Follow-ups are simple: Gradio keeps a case ID and a list of reported messages in `gr.State`. `run_question()` validates the new message, combines it with previous messages and starts the same LangGraph again. This keeps the three agent classes unchanged in purpose. No telemetry is collected or invented.

## Optional Tavily research
RAG searches our local MITRE index; Tavily searches public websites. The checkbox decides whether the Investigation Agent uses both. `tavily_search()` calls the fixed HTTPS endpoint and keeps up to three permitted excerpts. The Investigation Agent interprets them, and the Reviewer checks web claims against the excerpts. `W1` is a source label, not evidence of an attack. Python checks the returned links and citation IDs; the UI and export display them. If the call fails, the same agents continue using MITRE. No new agent, no new graph edge, no new package. To test: enable the checkbox, ask about recent IIS vulnerabilities, inspect Live Research and Agent Monitor; repeat with the checkbox off.


## MITRE Threat Map (final presentation update)
WHAT: A dynamic hierarchy of possible attacker objectives and techniques. WHY: An analyst can understand how MITRE concepts relate without reading long paragraphs. HOW: The existing `selected_cards(state)` picks only reviewer-approved candidate IDs from retrieved official cards. `hierarchy_for(state)` groups these by tactic and technique, then renders HTML nodes and CSS connectors. It does not call the LLM, retrieve new data, or invent links. Gradio's button switches to the MITRE tab; existing display callbacks refresh the graph. Inputs: reviewed state containing `sources` and `selected`. Output: HTML map with official links. A missing or incomplete review produces an empty-state message. Test it with two different questions and verify that the technique IDs change, then submit empty input and check the old map disappears.
