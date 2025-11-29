# 🏗️ Architecture Guide

This document provides a technical deep-dive into the Vinci Logic SOC Agent architecture.

---

## Overview

The SOC Agent is built on a **modular tool-based architecture** where an AI orchestrator (powered by LangChain/LangGraph) coordinates specialized tools to perform security investigations.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         VINCI LOGIC SOC AGENT                           │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                      INPUT LAYER                                   │ │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐               │ │
│  │  │   Alerts    │  │   Emails    │  │ TheHive     │               │ │
│  │  │  (SIEM/EDR) │  │   (.eml)    │  │   Cases     │               │ │
│  │  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘               │ │
│  └─────────┼────────────────┼────────────────┼───────────────────────┘ │
│            │                │                │                         │
│            └────────────────┼────────────────┘                         │
│                             ▼                                          │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                   ANONYMIZATION LAYER                             │ │
│  │                    (Groq LLM - Optional)                          │ │
│  │  • Preserves: External IPs, Domains, Hashes, URLs                 │ │
│  │  • Anonymizes: Usernames, Internal IPs, Hostnames, Paths          │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                             │                                          │
│                             ▼                                          │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                    AI ORCHESTRATOR                                │ │
│  │              (LangChain + LangGraph + Gemini 2.0)                 │ │
│  │                                                                   │ │
│  │  • Alert Classification                                          │ │
│  │  • Investigation Planning                                         │ │
│  │  • Tool Selection & Execution                                     │ │
│  │  • Report Generation                                              │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                             │                                          │
│            ┌────────────────┼────────────────┐                         │
│            ▼                ▼                ▼                         │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                       TOOL LAYER                                  │ │
│  │                                                                   │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐            │ │
│  │  │  IOC Lookup  │  │    Email     │  │    SIEM      │            │ │
│  │  │              │  │   Analysis   │  │ (OpenSearch) │            │ │
│  │  │ • VirusTotal │  │              │  │              │            │ │
│  │  │ • AbuseIPDB  │  │ • Headers    │  │ • Events     │            │ │
│  │  │ • Shodan     │  │ • Content    │  │ • Logs       │            │ │
│  │  │ • HybridAnal │  │ • Images     │  │ • Alerts     │            │ │
│  │  └──────────────┘  └──────────────┘  └──────────────┘            │ │
│  │                                                                   │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐            │ │
│  │  │    O365      │  │    Image     │  │   Sandbox    │            │ │
│  │  │  Security    │  │   Analyzer   │  │   Analysis   │            │ │
│  │  │              │  │              │  │              │            │ │
│  │  │ • Logins     │  │ • OCR        │  │ • Hybrid     │            │ │
│  │  │ • Sessions   │  │ • QR Codes   │  │   Analysis   │            │ │
│  │  │ • Actions    │  │ • Pixels     │  │ • Any.Run    │            │ │
│  │  └──────────────┘  └──────────────┘  └──────────────┘            │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                             │                                          │
│                             ▼                                          │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                   INTEGRATION LAYER                               │ │
│  │  ┌──────────────────────┐  ┌──────────────────────┐              │ │
│  │  │      TheHive         │  │     Web Search       │              │ │
│  │  │                      │  │                      │              │ │
│  │  │ • Case Management    │  │ • Threat Research    │              │ │
│  │  │ • Observable Store   │  │ • CVE Lookup         │              │ │
│  │  │ • Historical Data    │  │ • OSINT              │              │ │
│  │  └──────────────────────┘  └──────────────────────┘              │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                             │                                          │
│                             ▼                                          │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                      OUTPUT LAYER                                 │ │
│  │  • Structured Investigation Report (MITRE ATT&CK aligned)         │ │
│  │  • TheHive Case Updates                                           │ │
│  │  • Recommended Actions                                            │ │
│  └───────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. AI Orchestrator (`soc_agent.py`)

The brain of the system, responsible for:

- **Alert Classification**: Determines alert type (malware, phishing, impossible travel, etc.)
- **Investigation Planning**: Creates a step-by-step investigation plan
- **Tool Orchestration**: Decides which tools to call and in what order
- **Report Generation**: Synthesizes findings into structured reports

**Technology Stack**:
- LangChain: Tool integration framework
- LangGraph: Stateful agent workflows
- Gemini 2.0: Large language model for reasoning

```python
# Agent creation with ReAct pattern
agent = create_react_agent(
    model=ChatGoogleGenerativeAI(model="gemini-2.0-flash-exp"),
    tools=[virustotal_lookup, email_analysis, opensearch_query, ...],
    system_prompt=SYSTEM_PROMPT
)
```

### 2. Anonymization Module (`groq_anonymizer.py`)

Protects sensitive data while preserving investigation-critical IOCs.

**Architecture**:
```
Input Alert → Entity Extraction (Groq LLM) → Classification → Mapping Generation → Output
                                                    │
                                   ┌────────────────┴────────────────┐
                                   │                                 │
                            Preserve (IOCs)                  Anonymize (PII)
                            • External IPs                   • Usernames
                            • Domains                        • Internal IPs
                            • File Hashes                    • Hostnames
                            • URLs                           • File Paths
```

**Key Features**:
- Session-based mapping for de-anonymization
- Smart classification using Groq LLM (gemma2-9b-it)
- Preserves investigation context while protecting privacy

### 3. Tool Layer

Each tool is a self-contained module with:
- Input validation
- Error handling
- Structured output

#### IOC Lookup (`tool_ioc_lookup.py`)

Multi-source threat intelligence enrichment:

```python
def enriched_ioc_lookup(ioc: str) -> Dict:
    """
    Queries:
    - VirusTotal: Malware detection, file reputation
    - AbuseIPDB: IP abuse reports, confidence scores
    - Shodan: Open ports, vulnerabilities, services
    - Hybrid Analysis: Sandbox results (for file hashes)
    """
```

#### Email Analysis (`tool_email_analysis.py`)

Comprehensive email security analysis:

```
Email File (.eml)
       │
       ├─→ Header Analysis
       │   • SPF/DKIM/DMARC verification
       │   • Routing path inspection
       │   • Spoofing detection
       │
       ├─→ Content Analysis
       │   • Phishing pattern detection
       │   • Social engineering indicators
       │   • URL extraction
       │
       ├─→ Image Analysis
       │   • OCR text extraction
       │   • QR code detection
       │   • Tracking pixel identification
       │
       └─→ Attachment Analysis
           • Hash calculation
           • Malware scanning
           • Sandbox detonation
```

#### SIEM Integration (`tool_opensearch.py`)

Windows event investigation:

```python
# Supported queries
- analyze_windows_events(hostname, timerange)
- detect_lateral_movement(source_host, timerange)
- get_process_tree(process_id, hostname)
- search_by_event_id(event_id, timerange)
- get_user_activity(username, timerange)
```

#### Office 365 Security (`tool_o365_opensearch.py`)

Cloud security investigation:

```python
# Available functions
- o365_get_logged_user_location(username, timerange)
- o365_get_failed_user_logins(username, timerange)
- o365_get_successful_user_logins(username, timerange)
- o365_get_user_sessions(username, timerange)
- o365_get_user_actions(username, timerange)
```

---

## Data Flow

### Alert Investigation Flow

```
1. INPUT
   Alert Text → Alert Classifier → alert_type
   
2. ANONYMIZATION (if enabled)
   Alert Text → Entity Extraction → Anonymized Alert
   
3. INVESTIGATION
   Anonymized Alert → AI Orchestrator
                          │
                          ├─→ IOC Enrichment (parallel)
                          │   • VirusTotal
                          │   • AbuseIPDB
                          │   • Shodan
                          │
                          ├─→ SIEM Queries
                          │   • Related events
                          │   • User activity
                          │   • Process execution
                          │
                          └─→ Historical Analysis
                              • Similar cases
                              • Past resolutions
                              
4. SYNTHESIS
   All Findings → Report Generator → Investigation Report
   
5. OUTPUT
   Report → De-anonymization (if needed) → Final Report
```

### Email Analysis Flow

```
1. PARSING
   .eml file → Email Parser → Structured Data
   
2. ANALYSIS (parallel)
   ├─→ Headers → Authentication Check
   ├─→ Body → Phishing Indicators
   ├─→ URLs → IOC Enrichment
   ├─→ Images → OCR + QR Detection
   └─→ Attachments → Hash + Sandbox
   
3. SCORING
   All Results → Phishing Score Calculator → 0-100 Score
   
4. REPORTING
   Score + Details → Report Generator → Email Security Report
```

---

## Technology Stack

| Component | Technology | Purpose |
|-----------|------------|---------|
| **AI Framework** | LangChain + LangGraph | Tool orchestration, agent workflows |
| **LLM (Reasoning)** | Gemini 2.0 | Investigation reasoning, report generation |
| **LLM (Anonymization)** | Groq (gemma2-9b-it) | Fast entity extraction |
| **Threat Intel** | VirusTotal, AbuseIPDB, Shodan | IOC enrichment |
| **Sandbox** | Hybrid Analysis, Any.Run | Malware analysis |
| **SIEM** | OpenSearch | Log queries, event correlation |
| **Case Management** | TheHive | Incident tracking |
| **Image Processing** | Tesseract, pyzbar, PIL | OCR, QR detection |
| **Email Parsing** | Python email library, BeautifulSoup | Email analysis |

---

## Extension Points

### Adding a New Tool

1. Create tool function in `src/tools/`:

```python
# src/tools/tool_new_service.py

def new_service_lookup(ioc: str) -> Dict[str, Any]:
    """
    Query NewService for IOC information.
    
    Args:
        ioc: The indicator to look up
        
    Returns:
        Dict with lookup results
    """
    # Implementation
    pass
```

2. Register in `soc_agent.py`:

```python
from tools.tool_new_service import new_service_lookup

# Add to tools list
tools = [
    virustotal_lookup,
    new_service_lookup,  # New tool
    ...
]
```

### Adding a New Alert Type

1. Add classification logic:

```python
# In classify_security_alert()
if 'new_pattern' in alert_text.lower():
    return {'type': 'new_alert_type'}
```

2. Create investigation prompt:

```python
# In investigate_alert()
elif alert_type == 'new_alert_type':
    prompt = """
    Investigation protocol for new_alert_type...
    """
```

---

## Performance Considerations

### API Rate Limits

| Service | Free Tier Limit | Recommendation |
|---------|-----------------|----------------|
| VirusTotal | 4 req/min | Use caching |
| AbuseIPDB | 1000 req/day | Batch queries |
| Shodan | 1 req/sec | Sequential calls |
| Groq | 30 req/min | Batch anonymization |

### Optimization Strategies

1. **Parallel IOC Enrichment**: Query multiple sources simultaneously
2. **Result Caching**: Cache recent lookups (TTL: 1 hour)
3. **Lazy Loading**: Only load tools when needed
4. **Batch Processing**: Group similar queries

---

## Security Considerations

### API Key Management

- Store in `.env` file (never commit)
- Use environment variables in production
- Rotate keys regularly

### Data Protection

- Anonymization enabled by default
- Session mappings stored in memory only
- No persistent storage of sensitive data

### Network Security

- All API calls over HTTPS
- Certificate validation enabled
- Proxy support for corporate environments

---

## Future Roadmap

- [ ] Real-time alert streaming
- [ ] Multi-tenant support
- [ ] Custom playbook definitions
- [ ] Enhanced ML-based classification
- [ ] Integration with more SIEM platforms
