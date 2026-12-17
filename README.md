# CyberShield AI — SOC Intelligence & Investigation Assistant

## 1. Project Overview

CyberShield AI is an agentic AI assistant designed for SOC analysts, detection engineers, incident responders and cybersecurity students.

Junior analysts may know that an activity is suspicious but may not know which threat it represents, which logs to check or how to respond. CyberShield helps by turning a cybersecurity question or a description of suspicious activity into a structured investigation.

The system identifies possible threats, assesses potential severity, maps relevant MITRE ATT&CK techniques, recommends security logs to investigate and provides defensive recommendations.

Agentic AI is useful for this problem because security investigations require understanding context, retrieving relevant information and reviewing conclusions. The project divides these tasks between three specialized agents instead of relying on a single LLM response.

This is an educational and advisory project. It does not connect to real endpoints, confirm compromises or execute response actions. AI assistance was used during development.

## 2. Project Structure

| File | Description |
| --- | --- |
| `CyberShield_AI_SOC_Threat_Map.ipynb` | Main Google Colab notebook |
| `app.py` | Python application source code |
| `requirements.txt` | Required Python libraries |
| `test_app.py` | Automated offline tests |
| Testing notebook | Additional tests and live verification instructions |
| `TEST_RESULTS.txt` | Recorded test results |
| `workflow.mmd` | Agent workflow diagram source |
| `LEARNING_GUIDE.md` | Project learning guide |
| `DEFENSE_GUIDE.md` | Project discussion and explanation guide |
| `DEVELOPMENT_LOG.md` | Development history and design decisions |
| `.gitignore` | Files excluded from Git |

## 3. Architecture Diagram

```mermaid
flowchart LR
    U[Analyst] --> UI[Gradio dashboard]
    UI --> G[LangGraph]
    G --> A[Three specialized agents]
    A --> L[Groq LLM]
    A --> R[LangChain RAG]
    R --> M[MITRE ATT&CK STIX data]
    A --> W[Optional Tavily search]
    G --> UI
    UI --> O[Reviewed report and MITRE Threat Map]
```

Gradio provides the interface. LangGraph manages agent execution and routing. LangChain retrieves relevant security references from the MITRE ATT&CK knowledge base. Groq provides the language model, and Tavily provides optional public threat research.

## 4. Workflow Diagram and Explanation

```mermaid
flowchart TD
    Q[Analyst question] --> G{Input guardrails}
    G -->|Invalid or suspicious input| X[Reject and log]
    G -->|Valid input| T[Triage Agent]
    T --> I[Investigation Agent]
    K[MITRE RAG] --> I
    W[Optional Tavily search] --> I
    I --> R[Reviewer and Report Agent]
    R --> D{Useful additional search needed?}
    D -->|Yes, at most once| I
    D -->|Finish| O[Reviewed report]
    O --> F[Optional analyst follow-up]
```

The analyst submits a question, and input guardrails check it before the agents run. Triage identifies the possible threat category and information gaps. Investigation retrieves relevant security references and analyzes the reported activity. The Reviewer checks the findings and produces the final report.

The advanced reasoning pattern used is Reflection. The Reviewer can request one additional, targeted RAG search when it could improve the findings. LangGraph manages this decision point and limits the workflow to two investigation rounds per run.

If information must come from the analyst, the system asks a follow-up question. Up to four follow-up messages can be submitted within the same case. Each starts a new graph run with the existing reported context.

## 5. Agents and Their Roles

| Agent | Responsibility |
| --- | --- |
| Triage Agent | Understands the question, identifies potential severity and suggests what to investigate. |
| Investigation Agent | Analyzes possible threats, retrieves MITRE references, uses optional live research and recommends relevant telemetry. |
| Reviewer and Report Agent | Reviews the findings, challenges unsupported conclusions, requests another search when useful and produces the final assessment. |

All three agents use the same configured live LLM. The summary is part of the reviewed report, not a separate agent.

## 6. Technologies & AI Tools Used

| Technology | Purpose |
| --- | --- |
| Python | Application logic and security checks |
| Google Colab | Development and execution environment |
| Groq / ChatGroq | LLM inference using `openai/gpt-oss-120b` by default |
| LangGraph | Multi-agent orchestration and conditional routing |
| LangChain | Retrieval-Augmented Generation (RAG) |
| Hugging Face MiniLM | Local text embeddings |
| InMemoryVectorStore | Semantic search over MITRE technique documents |
| MITRE ATT&CK | Official threat, detection and mitigation knowledge |
| Tavily | Optional live search of public cybersecurity references |
| Gradio | Interactive dashboard |
| pytest | Automated testing |

### MITRE ATT&CK and RAG

The application downloads the official MITRE ATT&CK Enterprise v20.1 STIX dataset at runtime. Technique documents are converted into embeddings and stored in a local vector store. The Investigation Agent retrieves three similar technique cards for analysis. The Reviewer selects up to two relevant candidate techniques, or none if the information does not support a mapping.

The application follows official STIX relationships to display tactics, techniques, sub-techniques, historical procedures, detection strategies, analytics, log sources and mitigations. The Threat Map is built from these relationships, not invented by the LLM. It shows classification, not an observed attack sequence.

### External tool: Tavily

The Investigation Agent can optionally search public cybersecurity sources through the Tavily API. Retrieved excerpts are provided to the Reviewer and can be cited in the report. Search is read-only, limited to selected public domains and up to three results per run. If Tavily is disabled or unavailable, MITRE-only analysis remains available. Public references are not evidence that an incident occurred.

## 7. Security and Monitoring

The project uses the following security mechanisms:

- Input validation and basic prompt injection pattern screening.
- Separation of trusted instructions from user input and retrieved content.
- Validation of MITRE candidate IDs and web reference IDs against retrieved sources.
- Restricted, read-only tools and bounded investigation retries.
- Secure API key handling through Colab Secrets or local environment settings.
- No arbitrary command execution or automatic response actions.

The Agent Monitor displays execution status, duration, retrieved references, routing decisions and sanitized errors. Failed investigations are not presented as successfully reviewed reports.

These safeguards reduce risk but cannot prevent every prompt injection or inaccurate model interpretation. Use fictional or non-confidential questions only; text is sent to Groq and, when enabled, Tavily.

## 8. Installation and Setup Instructions

Google Colab is the recommended environment.

1. Open `CyberShield_AI_SOC_Threat_Map.ipynb` in Google Colab.
2. Open Secrets using the key icon in the sidebar.
3. Add `GROQ_API_KEY` and enable notebook access.
4. Optionally add `TAVILY_API_KEY` and enable access for live research.
5. Run the notebook cells in order to install dependencies, initialize the model and build the MITRE knowledge base.

The embedding model runs locally, so no additional paid embedding API is required. Internet access is required for installation, dataset downloads and live model calls. A GPU is not required. Model availability and API quota depend on the provider account.

For local use, install dependencies with:

```bash
pip install -r requirements.txt
```

Configure the API key securely and use the initialization shown in the notebook: create ChatGroq, call `build_rag()`, `build_graph(llm, retriever)` and `build_ui(graph)`, then launch Gradio with `share=False`, `css=CSS` and `theme='soft'`. Never commit API keys to GitHub.

## 9. How to Run the Project

Run the notebook and launch the Gradio dashboard. Set a separate demo password when prompted and open the temporary link using the username `analyst`.

Enter a question such as:

> A user downloaded an unknown file and a scheduled task was created shortly afterward.

Click Investigate / new case. The system produces a reviewed assessment with possible threats, candidate MITRE mappings, suggested detection methods, recommended defensive actions and missing information.

The dashboard includes Summary, Triage, Investigation, MITRE ATT&CK, Detection Engineering, Response & Mitigation, Live Research and Agent Monitor views. Detection references can be filtered by platform. The Agent Workflow, Architecture and MITRE Threat Map buttons show the corresponding views.

To continue an investigation, answer the follow-up question and select Investigate follow-up. To save the reviewed report, use the export button. Reports are downloaded as Markdown files. Stop the Gradio server when finished.

## 10. Testing

The project includes offline tests using artificial fixtures and scripted model responses. These are separate from live LLM investigations.

| Test category | Expected behavior |
| --- | --- |
| Normal input | Produce a reviewed assessment and relevant references. |
| Invalid input | Reject empty or invalid input. |
| Tool or agent failure | Display the failure without inventing results. |
| Security attack | Reject recognized prompt injection patterns. |
| Reflection | Allow one useful additional search and stop at the limit. |
| Reference validation | Reject unsupported mapping or citation IDs. |

Run the offline tests using:

```bash
python -m pytest -q
```

The recorded local result for this version is 19 passed and 1 skipped. See `TEST_RESULTS.txt` for the actual local results and the testing notebook for additional checks. These results do not establish live model accuracy.

Live Colab demonstrations produced reviewed assessments and MITRE maps for suspicious file activity, scheduled tasks and denial-of-service symptoms. Optional Tavily research also returned public references. These demonstrations are not a formal accuracy evaluation or proof that every failure and reflection path works with the live model.

## 11. Limitations

- Assessments are based on the analyst's description, not independently collected security evidence.
- MITRE mappings are possible techniques, not confirmed attacks.
- LLM responses and retrieved references may be inaccurate or incomplete.
- Suggested telemetry depends on platform and logging configuration.
- Case context is session-local and is not stored permanently.
- No real containment, scanning or remediation is performed.

## 12. Future Improvements

- Evaluate threat classification and retrieval accuracy with a larger set of test questions.
- Improve review of unsupported or misleading conclusions.
- Add secure case history and carefully scoped SIEM integration.

## References

- MITRE ATT&CK: https://attack.mitre.org/
- MITRE ATT&CK STIX dataset: https://github.com/mitre-attack/attack-stix-data
- ATT&CK terms of use: https://attack.mitre.org/resources/terms-of-use/
- ATT&CK detection data model: https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections/
- Groq model documentation: https://console.groq.com/docs/models
- Tavily Search API: https://docs.tavily.com/documentation/api-reference/search

-https://github.com/SDAIAAcademy 
