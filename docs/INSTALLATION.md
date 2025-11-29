# 📦 Installation Guide

This guide will walk you through setting up the Vinci Logic SOC Agent on your system.

---

## System Requirements

### Operating System
- **Recommended**: Debian 11/12 or Ubuntu 22.04/24.04
- **Also supported**: Any Linux distribution, macOS, Windows (with WSL2)

### Hardware
- **CPU**: 2+ cores recommended
- **RAM**: 4GB minimum, 8GB recommended
- **Storage**: 1GB for the application + space for logs

### Software Prerequisites
- Python 3.9 or higher
- pip (Python package manager)
- Git

---

## Step 1: System Dependencies

### Debian/Ubuntu

```bash
# Update package list
sudo apt-get update

# Install Python and pip
sudo apt-get install -y python3 python3-pip python3-venv

# Install Tesseract OCR (for image text extraction)
sudo apt-get install -y tesseract-ocr tesseract-ocr-eng tesseract-ocr-fra

# Install ZBar (for QR code detection)
sudo apt-get install -y libzbar0 libzbar-dev

# Install OpenCV dependencies
sudo apt-get install -y libgl1-mesa-glx libglib2.0-0
```

### Verify Installation

```bash
# Check Python version (should be 3.9+)
python3 --version

# Check Tesseract
tesseract --version

# Check ZBar
which zbarimg
```

---

## Step 2: Clone the Repository

```bash
# Clone the repository
git clone https://github.com/Ayanoh/vinci-logic-soc-agent.git

# Navigate to the project directory
cd vinci-logic-soc-agent
```

---

## Step 3: Python Environment Setup

### Option A: Using Virtual Environment (Recommended)

```bash
# Create a virtual environment
python3 -m venv venv

# Activate the virtual environment
source venv/bin/activate  # Linux/macOS
# or
.\venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt
```

### Option B: System-wide Installation

```bash
# Install dependencies globally (not recommended)
pip install -r requirements.txt
```

---

## Step 4: Configuration

### Create Environment File

```bash
# Copy the example configuration
cp .env.example .env

# Edit with your favorite editor
nano .env  # or vim, code, etc.
```

### Required API Keys

At minimum, you need:

| Service | Purpose | Get API Key |
|---------|---------|-------------|
| **VirusTotal** | IOC reputation | [virustotal.com](https://www.virustotal.com/gui/my-apikey) |
| **Google Gemini** | AI reasoning | [aistudio.google.com](https://aistudio.google.com/app/apikey) |

### Recommended API Keys

For full functionality:

| Service | Purpose | Get API Key |
|---------|---------|-------------|
| **AbuseIPDB** | IP abuse reports | [abuseipdb.com](https://www.abuseipdb.com/account/api) |
| **Shodan** | Network intelligence | [shodan.io](https://account.shodan.io/) |
| **Groq** | Anonymization | [console.groq.com](https://console.groq.com/keys) |
| **Hybrid Analysis** | Malware sandbox | [hybrid-analysis.com](https://www.hybrid-analysis.com/my-account?tab=api-key) |

### Example .env Configuration

```env
# Required
VT_API_KEY=your_virustotal_key_here
GOOGLE_API_KEY=your_gemini_key_here

# Recommended
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
SHODAN_API_KEY=your_shodan_key_here
GROQ_API_KEY=your_groq_key_here

# TheHive (if using case management)
THEHIVE_URL=http://your-thehive:9000
THEHIVE_API_KEY=your_thehive_key_here

# OpenSearch (if using SIEM integration)
OPENSEARCH_HOST=your_opensearch_host
OPENSEARCH_PORT=9200
```

---

## Step 5: Verify Installation

### Run Configuration Check

```bash
python src/config.py
```

Expected output:
```
============================================================
VINCI LOGIC SOC AGENT - Configuration Check
============================================================
✅ All required configuration is present!
============================================================
```

### Test the Agent

```bash
python src/soc_agent.py
```

You should see:
```
=== SOC Agent with TheHive Integration ===

Choose mode:
1. Analyze an alert
2. Analyze a TheHive case
3. Analyze an email
Your choice (1, 2 or 3):
```

---

## Optional Integrations

### TheHive Setup

If you want to use TheHive for case management:

1. Install TheHive: [TheHive Installation Guide](https://docs.strangebee.com/thehive/installation/)
2. Create an API key in TheHive UI
3. Add to your `.env`:
   ```env
   THEHIVE_URL=http://your-thehive:9000
   THEHIVE_API_KEY=your_api_key
   ```

### OpenSearch SIEM Setup

If you want to query your SIEM:

1. Ensure OpenSearch is running and accessible
2. Add to your `.env`:
   ```env
   OPENSEARCH_HOST=your_host
   OPENSEARCH_PORT=9200
   OPENSEARCH_USER=your_user
   OPENSEARCH_PASSWORD=your_password
   ```

---

## Troubleshooting

### Common Issues

#### 1. Tesseract not found

```
Error: tesseract is not installed or not in PATH
```

**Solution**:
```bash
sudo apt-get install tesseract-ocr
```

#### 2. ZBar import error

```
ImportError: Unable to find zbar shared library
```

**Solution**:
```bash
sudo apt-get install libzbar0
```

#### 3. OpenCV error

```
ImportError: libGL.so.1: cannot open shared object file
```

**Solution**:
```bash
sudo apt-get install libgl1-mesa-glx
```

#### 4. API key errors

```
Error: Invalid API key for VirusTotal
```

**Solution**: Verify your API key is correct in `.env` file

---

## Next Steps

Once installation is complete:

1. Read the [Usage Guide](USAGE.md) to learn how to use the agent
2. Check the [Architecture](ARCHITECTURE.md) for technical details
3. See [API Reference](API_REFERENCE.md) for tool documentation

---

## Getting Help

If you encounter issues:

1. Check the [Troubleshooting](#troubleshooting) section above
2. Search existing [GitHub Issues](https://github.com/Ayanoh/vinci-logic-soc-agent/issues)
3. Create a new issue with:
   - Your OS and Python version
   - The error message
   - Steps to reproduce
