# 📚 API Reference

This document provides detailed documentation for all tools and functions in the Vinci Logic SOC Agent.

---

## Table of Contents

- [IOC Lookup Tools](#ioc-lookup-tools)
- [Email Analysis Tools](#email-analysis-tools)
- [SIEM Tools (OpenSearch)](#siem-tools-opensearch)
- [Office 365 Security Tools](#office-365-security-tools)
- [Image Analysis Tools](#image-analysis-tools)
- [Sandbox Analysis Tools](#sandbox-analysis-tools)
- [TheHive Integration Tools](#thehive-integration-tools)
- [Anonymization Tools](#anonymization-tools)

---

## IOC Lookup Tools

### `enriched_ioc_lookup(ioc: str) -> Dict`

Queries multiple threat intelligence sources for an IOC (Indicator of Compromise).

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `ioc` | `str` | IP address, domain, or file hash to look up |

**Returns:**
```python
{
    "ioc": "185.159.158.1",
    "ioc_type": "ip",  # "ip", "domain", or "file"
    "overall_malicious": True,
    "confidence_score": 0.85,
    "sources": {
        "virustotal": {
            "malicious": True,
            "malicious_count": 15,
            "benign_count": 70,
            "severity": "High"
        },
        "abuseipdb": {
            "abuse_confidence_score": 95,
            "total_reports": 230,
            "country": "RU",
            "isp": "Example Hosting"
        },
        "shodan": {
            "ports": [80, 443, 8080],
            "vulnerabilities": ["CVE-2020-1234"],
            "organization": "Hosting Provider X"
        }
    }
}
```

**Example:**
```python
from tool_ioc_lookup import enriched_ioc_lookup

result = enriched_ioc_lookup("185.159.158.1")
if result["overall_malicious"]:
    print(f"Malicious IP detected! Confidence: {result['confidence_score']}")
```

---

### `vt_lookup_ioc(api_key: str, ioc: str) -> Dict`

Direct VirusTotal lookup for an IOC.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `api_key` | `str` | VirusTotal API key |
| `ioc` | `str` | IP, domain, or file hash |

**Returns:**
```python
{
    "ioc": "example.com",
    "ioc_type": "domain",
    "malicious": True,
    "malicious_count": 12,
    "benign_count": 58,
    "severity": "Medium",
    "malware_type": "Phishing"  # For file hashes only
}
```

---

## Email Analysis Tools

### `analyze_email_file(email_path: str, enrich: bool = True) -> Dict`

Comprehensive email analysis including headers, content, URLs, images, and attachments.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `email_path` | `str` | Path to .eml file |
| `enrich` | `bool` | Enable IOC enrichment (default: True) |

**Returns:**
```python
{
    "headers_analysis": {
        "authentication": {
            "spf": "PASS",
            "dkim": "PASS",
            "dmarc": "PASS"
        },
        "key_headers": {
            "From": "sender@example.com",
            "To": "recipient@company.com",
            "Subject": "Important Notice",
            "Date": "Mon, 15 Jan 2025 10:00:00 +0000"
        },
        "suspicious_indicators": []
    },
    "content_analysis": {
        "phishing_indicators": [
            "Urgency language detected",
            "Credential request pattern"
        ],
        "social_engineering_score": 45
    },
    "urls_analysis": {
        "total_urls": 5,
        "malicious_urls": 1,
        "enrichment_results": {...}
    },
    "images_analysis": {
        "total_images": 3,
        "tracking_pixels": 1,
        "qr_codes": [],
        "ocr_text": "Click here to verify"
    },
    "attachments_analysis": {
        "files": [
            {
                "filename": "invoice.pdf",
                "size": 45678,
                "md5": "abc123...",
                "sha256": "def456...",
                "verdict": "clean"
            }
        ]
    },
    "verdict": "SUSPICIOUS",
    "phishing_score": 45
}
```

**Example:**
```python
from tool_email_analysis import analyze_email_file

result = analyze_email_file("/path/to/suspicious.eml")
print(f"Verdict: {result['verdict']}")
print(f"Phishing Score: {result['phishing_score']}/100")
```

---

### `analyze_headers(msg) -> Dict`

Analyzes email headers for authentication and anomalies.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `msg` | `email.message.Message` | Parsed email message object |

**Returns:**
```python
{
    "authentication": {
        "spf": "PASS|FAIL|NOT_CHECKED",
        "dkim": "PASS|FAIL|NOT_CHECKED",
        "dmarc": "PASS|FAIL|NOT_CHECKED"
    },
    "routing_path": [
        {"server": "mx1.example.com", "full_header": "..."}
    ],
    "suspicious_indicators": [
        "Reply-To domain differs from From domain"
    ],
    "key_headers": {...}
}
```

---

## SIEM Tools (OpenSearch)

### `analyze_windows_events(hostname: str, timerange: str = "24h") -> Dict`

Retrieves and analyzes Windows events for a specific host.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `hostname` | `str` | Target hostname |
| `timerange` | `str` | Time range (e.g., "24h", "7d", "30d") |

**Returns:**
```python
{
    "hostname": "WORKSTATION-01",
    "total_events": 1234,
    "event_summary": {
        "4624": 45,  # Successful logon
        "4625": 12,  # Failed logon
        "4688": 89,  # Process creation
        "4672": 5    # Special privileges assigned
    },
    "suspicious_events": [
        {
            "event_id": 4688,
            "timestamp": "2025-01-15T10:45:00Z",
            "process": "powershell.exe",
            "command_line": "powershell -enc ..."
        }
    ]
}
```

---

### `detect_lateral_movement(source_host: str, timerange: str = "7d") -> Dict`

Detects potential lateral movement from a compromised host.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `source_host` | `str` | Suspected compromised host |
| `timerange` | `str` | Time range to search |

**Returns:**
```python
{
    "source_host": "WORKSTATION-01",
    "lateral_movement_detected": True,
    "target_hosts": [
        {
            "hostname": "SERVER-01",
            "connection_count": 15,
            "first_seen": "2025-01-15T08:00:00Z",
            "protocols": ["SMB", "WinRM"]
        }
    ],
    "suspicious_patterns": [
        "Multiple RDP connections to different hosts",
        "PsExec execution detected"
    ]
}
```

---

### `get_process_tree(process_id: str, hostname: str) -> Dict`

Reconstructs the process tree for forensic analysis.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `process_id` | `str` | Target process ID |
| `hostname` | `str` | Host where process ran |

**Returns:**
```python
{
    "process": {
        "pid": "1234",
        "name": "powershell.exe",
        "command_line": "powershell -enc ...",
        "user": "DOMAIN\\user",
        "parent": {
            "pid": "5678",
            "name": "cmd.exe",
            "parent": {
                "pid": "9012",
                "name": "explorer.exe"
            }
        },
        "children": [
            {"pid": "2345", "name": "conhost.exe"}
        ]
    }
}
```

---

## Office 365 Security Tools

### `o365_get_logged_user_location(username: str, timerange: str = "7d") -> Dict`

Gets login locations for impossible travel analysis.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `username` | `str` | User email or UPN |
| `timerange` | `str` | Time range to search |

**Returns:**
```python
{
    "username": "user@company.com",
    "locations": [
        {
            "timestamp": "2025-01-15T10:00:00Z",
            "city": "Paris",
            "country": "France",
            "ip": "92.184.105.234",
            "coordinates": {"lat": 48.8566, "lon": 2.3522}
        },
        {
            "timestamp": "2025-01-15T10:30:00Z",
            "city": "Beijing",
            "country": "China",
            "ip": "185.159.158.1",
            "coordinates": {"lat": 39.9042, "lon": 116.4074}
        }
    ],
    "impossible_travel_detected": True,
    "anomaly_score": 0.95
}
```

---

### `o365_get_failed_user_logins(username: str, timerange: str = "24h") -> Dict`

Gets failed login attempts for brute force detection.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `username` | `str` | User email or UPN |
| `timerange` | `str` | Time range to search |

**Returns:**
```python
{
    "username": "user@company.com",
    "total_failures": 45,
    "failure_reasons": {
        "InvalidPassword": 40,
        "AccountLocked": 5
    },
    "source_ips": [
        {"ip": "185.159.158.1", "count": 35, "country": "Russia"},
        {"ip": "103.45.67.89", "count": 10, "country": "China"}
    ],
    "brute_force_detected": True
}
```

---

### `o365_get_user_actions(username: str, timerange: str = "24h") -> Dict`

Gets user actions for data exfiltration detection.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `username` | `str` | User email or UPN |
| `timerange` | `str` | Time range to search |

**Returns:**
```python
{
    "username": "user@company.com",
    "actions": [
        {
            "timestamp": "2025-01-15T10:00:00Z",
            "action": "FileDownloaded",
            "target": "confidential.xlsx",
            "client_ip": "185.159.158.1"
        }
    ],
    "suspicious_actions": [
        "Mass file download detected (50+ files)",
        "SharePoint external sharing enabled"
    ],
    "exfiltration_risk": "HIGH"
}
```

---

## Image Analysis Tools

### `EnhancedImageAnalyzer.analyze_image(image_data: bytes) -> Dict`

Analyzes an image for security threats.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `image_data` | `bytes` | Raw image bytes |

**Returns:**
```python
{
    "dimensions": {"width": 800, "height": 600},
    "is_tracking_pixel": False,
    "qr_codes": [
        {
            "data": "https://malicious-site.com/phish",
            "is_suspicious": True,
            "reasons": ["Contains URL shortener"]
        }
    ],
    "ocr_text": "Click here to verify your account",
    "suspicious_text_patterns": [
        "Urgency pattern: 'verify your account'"
    ],
    "brand_detection": {
        "detected_brand": "PayPal",
        "confidence": 0.85,
        "potential_spoofing": True
    }
}
```

---

## Sandbox Analysis Tools

### `analyze_file_with_sandbox(file_path: str, service: str = "hybrid_analysis") -> Dict`

Submits a file to a malware sandbox for analysis.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `file_path` | `str` | Path to file |
| `service` | `str` | "hybrid_analysis" or "anyrun" |

**Returns:**
```python
{
    "file": "suspicious.exe",
    "sha256": "abc123...",
    "verdict": "malicious",
    "threat_score": 95,
    "threat_name": "Trojan.GenericKD",
    "behaviors": [
        "Creates persistence via registry",
        "Connects to C2 server",
        "Attempts privilege escalation"
    ],
    "network_indicators": [
        {"type": "domain", "value": "evil-c2.com"},
        {"type": "ip", "value": "185.159.158.1"}
    ],
    "file_indicators": [
        {"type": "mutex", "value": "Global\\Malware123"},
        {"type": "file_created", "value": "C:\\Windows\\Temp\\payload.dll"}
    ]
}
```

---

## TheHive Integration Tools

### `create_case(case_data: Dict) -> Dict`

Creates a new case in TheHive.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `case_data` | `Dict` | Case fields (title, description, severity, etc.) |

**Returns:**
```python
{
    "_id": "~53320",
    "title": "Malware Detection - BatTamper",
    "severity": 3,
    "status": "Open",
    "createdAt": "2025-01-15T10:00:00Z"
}
```

---

### `get_previous_cases(title: str, limit: int = 5) -> List[Dict]`

Searches for similar historical cases.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `title` | `str` | Search query (alert title) |
| `limit` | `int` | Maximum results |

**Returns:**
```python
[
    {
        "_id": "~53200",
        "title": "BatTamper Malware - Previous Incident",
        "status": "Resolved",
        "resolution": "TruePositive",
        "summary": "Contained via host isolation..."
    }
]
```

---

## Anonymization Tools

### `GroqAnonymizer.anonymize_alert(alert_data: Dict) -> Tuple[Dict, str, Dict]`

Anonymizes sensitive data while preserving IOCs.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `alert_data` | `Dict` | Alert containing sensitive data |

**Returns:**
```python
(
    # Anonymized alert
    {
        "alert": "Malware detected on HOST_001 by USER_001..."
    },
    # Session ID for de-anonymization
    "550e8400-e29b-41d4-a716-446655440000",
    # Mapping table
    {
        "USER_001": "john.smith",
        "HOST_001": "LAPTOP-FIN-078",
        "IP_INTERNAL_001": "192.168.1.100"
    }
)
```

---

### `GroqAnonymizer.deanonymize_result(result: str, session_id: str) -> str`

Restores original values from anonymized text.

**Parameters:**
| Name | Type | Description |
|------|------|-------------|
| `result` | `str` | Anonymized text |
| `session_id` | `str` | Session ID from anonymization |

**Returns:**
```python
"Malware detected on LAPTOP-FIN-078 by john.smith..."
```

---

## Error Handling

All tools follow a consistent error handling pattern:

```python
try:
    result = tool_function(params)
except ValueError as e:
    # Invalid input parameters
    return {"error": str(e), "error_type": "validation"}
except requests.RequestException as e:
    # API communication error
    return {"error": str(e), "error_type": "network"}
except Exception as e:
    # Unexpected error
    return {"error": str(e), "error_type": "internal"}
```

---

## Rate Limiting

Tools respect API rate limits:

| Service | Rate Limit | Handling |
|---------|------------|----------|
| VirusTotal | 4/min (free) | Automatic retry with backoff |
| AbuseIPDB | 1000/day | Daily counter |
| Shodan | 1/sec | Sequential with delay |
| Groq | 30/min | Queue with batching |
