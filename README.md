<div align="center">

# 🛡️ Vinci Logic SOC Agent

**AI-Powered Security Operations Center Agent for Automated Alert Investigation**

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![LangChain](https://img.shields.io/badge/LangChain-Powered-orange.svg)](https://langchain.com)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org)

*Part of the [Vinci Logic](https://vincilogic.com) Detection & Response as Code Platform*

[Features](#-key-features) • [Installation](#-quick-start) • [Usage](#usage) • [Documentation](#-documentation)

</div>

---

## 🎯 What is This?

**Vinci Logic SOC Agent** is an AI-powered investigation agent that automates security alert analysis. Built as part of the Vinci Logic platform, it reduces mean investigation time from **hours to minutes** by automatically:

- 🔍 Collecting context from SIEM, EDR, and security consoles
- 🧠 Analyzing alerts using advanced AI reasoning (Gemini 2.0)
- 📊 Generating structured reports aligned with MITRE ATT&CK framework
- 🔐 Protecting sensitive data through intelligent anonymization

> **Result**: 70% reduction in investigation time during real-world testing.

---

## 🌐 About Vinci Logic

Traditional SOCs suffer from **alert fatigue**, **false positive overload**, and **analyst burnout**. SOAR platforms and basic AI solutions often treat symptoms rather than root causes.

**Vinci Logic** introduces a paradigm shift: **Detection & Response as Code**

| Traditional SOC | Vinci Logic Approach |
|-----------------|---------------------|
| Analysts manually triage every alert | Automation-first: machines handle routine tasks |
| Detection rules disconnected from response | Each detection rule includes its response playbook |
| Generic alerts lack context | Alerts enriched with full investigation context |
| Hours per investigation | Minutes per investigation with AI agents |

This SOC Agent is the **AI Investigation Engine** that powers automated alert analysis within Vinci Logic.

<div align="center">

### Vinci Logic Platform

<p>
<img src="docs/images/vinci-logic-screenshot-1.png" alt="Vinci Logic Platform" width="48%">
<img src="docs/images/vinci-logic-screenshot-2.png" alt="Vinci Logic Dashboard" width="48%">
</p>

</div>

---

## ✨ Key Features

### 🔎 Multi-Source Threat Intelligence
Automatic IOC enrichment from multiple sources:
- **VirusTotal** - Malware detection & file reputation
- **AbuseIPDB** - IP abuse reports & confidence scores
- **Shodan** - Open ports, vulnerabilities, service information
- **Hybrid Analysis** - Sandbox analysis for suspicious files

### 📧 Advanced Email Analysis
Comprehensive phishing detection pipeline:
- Header authentication (SPF/DKIM/DMARC verification)
- Image analysis: OCR, QR code detection, tracking pixels, brand spoofing
- Attachment sandboxing with automated detonation
- Social engineering pattern detection (25+ techniques)

### 🖥️ SIEM Integration (OpenSearch)
Deep Windows investigation capabilities:
- Event ID analysis and correlation
- Lateral movement detection
- Process tree reconstruction
- User behavior analysis

### ☁️ Office 365 Security
Cloud compromise detection:
- Impossible travel analysis
- Brute force attempt detection
- Abnormal sign-in patterns
- Session anomaly investigation

### 🎭 Intelligent Anonymization
Privacy-preserving analysis using Groq LLM:
- **Preserves**: External IPs, malicious domains, file hashes, URLs (needed for threat intel)
- **Anonymizes**: Usernames, internal IPs, hostnames, file paths (sensitive internal data)

### 📋 TheHive Integration
Seamless incident response workflow:
- Automatic case creation and updates
- Observable extraction and enrichment
- Historical case correlation
- Resolution tracking

---

## 🏗️ Architecture Overview

<div align="center">
<p>
<img src="docs/images/soc-agent-screenshot-1.png" alt="SOC Agent Architecture" width="45%">
<img src="docs/images/soc-agent-screenshot-2.png" alt="SOC Agent Workflow" width="45%">
</p>
</div>

---

## 🚀 Quick Start

### Prerequisites
- Python 3.9+
- Debian/Ubuntu Linux (recommended)
- API keys for threat intelligence services

### Installation

```bash
# Clone the repository
git clone https://github.com/Ayanoh/vinci-logic-soc-agent.git
cd vinci-logic-soc-agent

# Install system dependencies (Debian/Ubuntu)
sudo apt-get update
sudo apt-get install -y tesseract-ocr libzbar0

# Install Python dependencies
pip install -r requirements.txt

# Configure environment variables
cp .env.example .env
# Edit .env with your API keys
```

### Configuration

Edit `.env` file with your API keys:

```env
# Threat Intelligence
VT_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
SHODAN_API_KEY=your_shodan_api_key
HYBRID_ANALYSIS_API_KEY=your_hybrid_analysis_api_key

# AI Models
GOOGLE_API_KEY=your_gemini_api_key
GROQ_API_KEY=your_groq_api_key

# TheHive
THEHIVE_URL=http://your-thehive-instance:9000
THEHIVE_API_KEY=your_thehive_api_key

# OpenSearch SIEM
OPENSEARCH_HOST=your_opensearch_host
OPENSEARCH_PORT=9200
OPENSEARCH_USER=your_username
OPENSEARCH_PASSWORD=your_password
```

### Usage

```bash
python src/soc_agent.py
```

Choose your analysis mode:
```
=== SOC Agent with TheHive Integration ===

Choose mode:
1. Analyze an alert
2. Analyze a TheHive case
3. Analyze an email
Your choice (1, 2 or 3):
```

---

## 📊 Sample Output

<div align="center">

### Investigation Report Examples

<p>
<img src="docs/images/output-screenshot-1.png" alt="Output Example 1" width="45%">
<img src="docs/images/output-screenshot-2.png" alt="Output Example 2" width="45%">
</p>

<p>
<img src="docs/images/output-screenshot-3.png" alt="Output Example 3" width="45%">
<img src="docs/images/output-screenshot-4.png" alt="Output Example 4" width="45%">
</p>

<p>
<img src="docs/images/output-screenshot-5.png" alt="Output Example 5" width="60%">
</p>

</div>

---

## 📖 Documentation

| Document | Description |
|----------|-------------|
| [Installation Guide](docs/INSTALLATION.md) | Detailed setup instructions |
| [Usage Guide](docs/USAGE.md) | How to use each analysis mode |
| [Architecture](docs/ARCHITECTURE.md) | Technical architecture details |
| [API Reference](docs/API_REFERENCE.md) | Tool functions documentation |

---

## 🛠️ Tools Overview

| Tool | Purpose | Data Sources |
|------|---------|--------------|
| `tool_ioc_lookup.py` | IOC enrichment | VirusTotal, AbuseIPDB, Shodan, Hybrid Analysis |
| `tool_email_analysis.py` | Email investigation | Headers, attachments, images |
| `tool_opensearch.py` | SIEM queries | Windows events, logs |
| `tool_o365_opensearch.py` | Cloud security | Azure AD, O365 logs |
| `tool_image_analyzer_enhanced.py` | Image forensics | OCR, QR codes, tracking pixels |
| `tool_sandbox_analyzer.py` | Malware analysis | Hybrid Analysis, Any.Run |
| `groq_anonymizer.py` | Data protection | Groq LLM |
| `thehive_tools.py` | Case management | TheHive API |

---

## 🙏 Acknowledgements

This project was developed during a 5-month internship at **Sekkera**, working on the **Vinci Logic** platform.

Special thanks to:
- **Tarek Redah** - Supervisor, for the opportunity and invaluable guidance
- **Zine Elabidine** - Colleague, for collaboration and support
- The entire **Sekkera team** for their expertise and teamwork

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**Built with ❤️ for the SOC community**

[Report Bug](https://github.com/Ayanoh/vinci-logic-soc-agent/issues) • [Request Feature](https://github.com/Ayanoh/vinci-logic-soc-agent/issues)

</div>
