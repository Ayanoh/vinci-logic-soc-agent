import os
import json
import re
from virustotal_python import Virustotal
from typing import Dict, Any
from OTXv2 import OTXv2, IndicatorTypes
import requests
from config import VT_API_KEY, ABUSEIPDB_API_KEY, SHODAN_API_KEY, HYBRID_ANALYSIS_API_KEY
import logging

# Configurer le logger
logger = logging.getLogger(__name__)


VT_API_KEY = os.getenv('VT_API_KEY', '')
OTX_API_KEY = ''
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')  # À obtenir sur https://www.abuseipdb.com/
SHODAN_API_KEY = os.getenv('SHODAN_API_KEY', '')     # À obtenir sur https://shodan.io/
HYBRID_ANALYSIS_API_KEY = os.getenv('HYBRID_ANALYSIS_API_KEY', '')  # À obtenir sur https://www.hybrid-analysis.com/

def _detect_ioc_type(ioc: str) -> str:
    """
    A naive helper to detect whether an IOC is a hash, IP address, or domain.
    - If it contains only hex chars and length in {32,40,64} => treat as file hash (MD5, SHA1, SHA256).
    - If it matches an IP (v4) regex => 'ip'.
    - Otherwise => 'domain'.
    """
    # Check for hash (MD5=32 hex, SHA1=40 hex, SHA256=64 hex).
    # You can adjust or expand for other hash lengths if needed.
    lower_ioc = ioc.lower()
    if re.fullmatch(r"[0-9a-f]{32}", lower_ioc):
        return "file"  # MD5
    elif re.fullmatch(r"[0-9a-f]{40}", lower_ioc):
        return "file"  # SHA1
    elif re.fullmatch(r"[0-9a-f]{64}", lower_ioc):
        return "file"  # SHA256
    
    # Check for IPv4
    ip_pattern = r"^((25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(25[0-5]|2[0-4]\d|[01]?\d?\d)$"
    if re.fullmatch(ip_pattern, ioc):
        return "ip"
    
    # Otherwise assume domain
    return "domain"

def _compute_severity(malicious_count: int, total_count: int) -> str:
    """
    Returns a simple severity rating based on malicious engine counts.
    FIX: Gère le cas où total_count est None
    """
    if malicious_count == 0:
        return "None"
    
    # FIX: Vérifier que total_count n'est pas None ou 0
    if total_count is None or total_count == 0:
        return "Unknown"
    
    ratio = malicious_count / total_count
    
    # Example thresholds:
    if ratio >= 0.6 or malicious_count >= 10:
        return "High"
    elif ratio >= 0.3 or malicious_count >= 5:
        return "Medium"
    else:
        return "Low"

def _is_ioc_malicious(vtotal: Virustotal, ioc: str, ioc_type: str) -> bool:
    """
    Helper that performs a quick check to see if the given IOC is malicious (malicious_count > 0).
    """
    if ioc_type == "file":
        endpoint = f"files/{ioc}"
    elif ioc_type == "ip":
        endpoint = f"ip_addresses/{ioc}"
    else:  # domain
        endpoint = f"domains/{ioc}"
    
    try:
        resp = vtotal.request(endpoint)
        data = resp.json().get("data", {})
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious_count = stats.get("malicious", 0)
        return malicious_count > 0
    except Exception:
        return False

def vt_lookup_ioc(api_key: str, ioc: str, verbose: bool = False) -> Dict[str, Any]:
    """
    A function that takes an IOC (IP, domain, or hash) and:
    1. Auto-detects IOC type (file hash, IP, or domain).
    2. Queries VirusTotal using virustotal-python.
    3. Returns:
       - malicious or not
       - how many engines flagged it malicious vs. benign
       - severity rating
       - best-guess malware type (for files)
       - related IOCs
    """
    vtotal = Virustotal(API_KEY=api_key)
    ioc_type = _detect_ioc_type(ioc)

    # Prepare a default result structure
    result = {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "malicious": False,
        "malicious_count": 0,
        "benign_count": 0,
        "severity": "None",
        "malware_type": None,
        #"related_iocs": {},  # We'll store lists of related IPs, domains, hashes, etc.
        #"raw_attributes": {}
    }

    if verbose:
      result["raw_attributes"] = {}
      result["related_iocs"] = {}

    # Determine the relevant endpoint and relationships to fetch
    # For files: 'files/{hash}' + relationships = contacted_ips, contacted_domains, similar_files
    # For domains: 'domains/{domain}' + relationships = communicating_files, downloaded_files, referrer_files, resolutions
    # For ip: 'ip_addresses/{ip}' + relationships = communicating_files, downloaded_files, resolutions
    if ioc_type == "file":
        endpoint = f"files/{ioc}"
        relationships = "contacted_ips,contacted_domains,similar_files"
    elif ioc_type == "ip":
        endpoint = f"ip_addresses/{ioc}"
        relationships = "communicating_files,downloaded_files,resolutions"
    else:  # domain
        endpoint = f"domains/{ioc}"
        relationships = "communicating_files,downloaded_files,referrer_files,resolutions"
    
    try:
        resp = vtotal.request(
            endpoint,
            params={"relationships": relationships}
        )
        data = resp.json().get("data", {})
        attributes = data.get("attributes", {})
        if verbose:
                result["raw_attributes"] = attributes  # If you want to expose raw info
        
        # 1) Compute malicious / benign from last_analysis_stats
        stats = attributes.get("last_analysis_stats", {})
        malicious_count = stats.get("malicious", 0)
        benign_count = stats.get("harmless", 0) + stats.get("undetected", 0)
        total_count = sum(stats.values())
        
        # Fill in malicious, counts, severity
        result["malicious_count"] = malicious_count
        result["benign_count"] = benign_count
        result["malicious"] = (malicious_count > 0)
        result["severity"] = _compute_severity(malicious_count, total_count)
        
        # 2) If file, try to identify malware type
        if ioc_type == "file":
            # popular_threat_classification can provide threat labels
            ptc = attributes.get("popular_threat_classification", {})
            suggested_threat_label = ptc.get("suggested_threat_label")
            if suggested_threat_label:
                result["malware_type"] = suggested_threat_label
            else:
                # fallback: try type_description
                result["malware_type"] = attributes.get("type_description")
        
        # 3) Gather related IOCs from relationships
        relationships_data = data.get("relationships", {})
        related_iocs = {
            "ips": [],
            "domains": [],
            "files": []
        }

        found_related_ips = []
        found_related_domains = []
        found_related_files = []

        for rel_name, rel_info in relationships_data.items():
            related_data = rel_info.get("data", [])
            for obj in related_data:
                obj_id = obj.get("id", "")
                obj_type = obj.get("type", "")
                if obj_type == "ip_address":
                    found_related_ips.append(obj_id)
                elif obj_type == "domain":
                    found_related_domains.append(obj_id)
                elif obj_type == "file":
                    found_related_files.append(obj_id)



        # For each requested relationship, parse out the data array
        for rel_name, rel_info in relationships_data.items():
            if "data" not in rel_info:
                continue
            for obj in rel_info["data"]:
                obj_id = obj.get("id", "")
                obj_type = obj.get("type", "")
                
                # "ip_address", "domain", or "file"
                if obj_type == "ip_address":
                    related_iocs["ips"].append(obj_id)
                elif obj_type == "domain":
                    related_iocs["domains"].append(obj_id)
                elif obj_type == "file":
                    related_iocs["files"].append(obj_id)

        # 4) Check each related IOC's own malicious status
        malicious_ips = []
        malicious_domains = []
        malicious_files = []

        # For performance, you might limit how many related IOCs to check
        for ip in found_related_ips:
            if _is_ioc_malicious(vtotal, ip, "ip"):
                malicious_ips.append(ip)

        for dom in found_related_domains:
            if _is_ioc_malicious(vtotal, dom, "domain"):
                malicious_domains.append(dom)

        for f in found_related_files:
            if _is_ioc_malicious(vtotal, f, "file"):
                malicious_files.append(f)

        related_iocs = {
            "ips": malicious_ips,
            "domains": malicious_domains,
            "files": malicious_files
        }
        

        if result["malicious"] or verbose:
            result["related_iocs"] = related_iocs

    except Exception as e:
        result["error"] = str(e)
    
    return result


def vt_lookup_hash(api_key: str, file_hash: str) -> dict:
    """
    Queries VirusTotal for a file hash using virustotal-python.
    Returns JSON-like dict, including whether it's malicious and any related IOCs.
    """
    vtotal = Virustotal(API_KEY=api_key)
    result = {
        "type": "hash",
        "query": file_hash,
        "attributes": {},
        "malicious": False,
        "related_iocs": {}
    }
    try:
        # Request file details + relationships (contacted_ips, contacted_domains, similar_files)
        # We add "params" to fetch those relationships in the same response
        resp = vtotal.request(
            f"files/{file_hash}",
            params={"relationships": "contacted_ips,contacted_domains,similar_files"}
        )
        json_resp = resp.json()

        data = json_resp.get("data", {})
        attributes = data.get("attributes", {})
        result["attributes"] = attributes

        # Check if malicious
        stats = attributes.get("last_analysis_stats", {})
        malicious_count = stats.get("malicious", 0)
        if malicious_count > 0:
            result["malicious"] = True

            # Get relationship data
            relationships = data.get("relationships", {})
            related_iocs = {}

            contacted_ips = relationships.get("contacted_ips", {}).get("data", [])
            if contacted_ips:
                related_iocs["contacted_ips"] = [ip.get("id") for ip in contacted_ips]

            contacted_domains = relationships.get("contacted_domains", {}).get("data", [])
            if contacted_domains:
                related_iocs["contacted_domains"] = [dom.get("id") for dom in contacted_domains]

            similar_files = relationships.get("similar_files", {}).get("data", [])
            if similar_files:
                related_iocs["similar_files"] = [f.get("id") for f in similar_files]

            result["related_iocs"] = related_iocs
    except Exception as e:
        result["error"] = str(e)

    return result


def vt_lookup_ip(api_key: str, ip_address: str) -> dict:
    """
    Queries VirusTotal for an IP address using virustotal-python.
    Returns a JSON-like dict with reputation details.
    """
    vtotal = Virustotal(API_KEY=api_key)
    result = {
        "type": "ip",
        "query": ip_address,
        "attributes": {},
    }
    try:
        resp = vtotal.request(f"ip_addresses/{ip_address}")
        json_resp = resp.json()
        result["attributes"] = json_resp.get("data", {}).get("attributes", {})
    except Exception as e:
        result["error"] = str(e)

    return result


def vt_lookup_domain(api_key: str, domain: str) -> dict:
    """
    Queries VirusTotal for a domain using virustotal-python.
    Returns a JSON-like dict with reputation details.
    """
    vtotal = Virustotal(API_KEY=api_key)
    result = {
        "type": "domain",
        "query": domain,
        "attributes": {},
    }
    try:
        resp = vtotal.request(f"domains/{domain}")
        json_resp = resp.json()
        result["attributes"] = json_resp.get("data", {}).get("attributes", {})
    except Exception as e:
        result["error"] = str(e)

    return result


def otx_lookup_hash(api_key: str, file_hash: str) -> dict:
    """
    Queries AlienVault OTX for a file hash using OTXv2.
    Returns JSON-like dict, including related IOCs if malicious.
    """
    otx = OTXv2(api_key)
    results = {
        "type": "hash",
        "query": file_hash,
        "otx_results": None,
        "malicious": False,
        "related_iocs": {}
    }

    try:
        # Choose correct IndicatorTypes if needed: FILE_HASH_MD5, FILE_HASH_SHA1, or FILE_HASH_SHA256
        # Using SHA256 as an example
        resp = otx.get_indicator_details_full(IndicatorTypes.FILE_HASH_SHA256, file_hash)
        results["otx_results"] = resp

        # Check pulses for malicious verdict
        pulses = resp.get("pulse_info", {}).get("pulses", [])
        if pulses:
            results["malicious"] = True

            # Gather related IOCs
            related_ips = set()
            related_domains = set()
            related_hashes = set()

            for pulse in pulses:
                indicators = pulse.get("indicators", [])
                for ioc in indicators:
                    ioc_type = ioc.get("type")
                    ioc_value = ioc.get("indicator")
                    if ioc_type == "IPv4":
                        related_ips.add(ioc_value)
                    elif ioc_type in ["domain", "hostname"]:
                        related_domains.add(ioc_value)
                    elif ioc_type in ["FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256"]:
                        # Avoid re-listing the same file hash
                        if ioc_value.lower() != file_hash.lower():
                            related_hashes.add(ioc_value)

            results["related_iocs"] = {
                "ips": list(related_ips),
                "domains": list(related_domains),
                "other_file_hashes": list(related_hashes)
            }

    except Exception as e:
        results["error"] = str(e)
    return results


def otx_lookup_ip(api_key: str, ip_address: str) -> dict:
    """
    Queries AlienVault OTX for an IP address using OTXv2.
    Returns a JSON-like dict with any details or pulses.
    """
    otx = OTXv2(api_key)
    results = {
        "type": "ip",
        "query": ip_address,
        "otx_results": None
    }

    try:
        indicator_details = otx.get_indicator_details_full(IndicatorTypes.IPv4, ip_address)
        results["otx_results"] = indicator_details
    except Exception as e:
        results["error"] = str(e)
    return results


def otx_lookup_domain(api_key: str, domain: str) -> dict:
    """
    Queries AlienVault OTX for a domain using OTXv2.
    Returns a JSON-like dict with any details or pulses.
    """
    otx = OTXv2(api_key)
    results = {
        "type": "domain",
        "query": domain,
        "otx_results": None
    }

    try:
        indicator_details = otx.get_indicator_details_full(IndicatorTypes.DOMAIN, domain)
        results["otx_results"] = indicator_details
    except Exception as e:
        results["error"] = str(e)
    return results


if __name__ == "__main__":

    hash_to_check = "9198587cb5ed3fac57fe2693b7218dca"
    ip_to_check = "175.27.241.169"
    domain_to_check = "google.com"

    sample_hash = "44d88612fea8a8f36de82e1278abb02f"  # EICAR test MD5
    sample_ip = "8.8.8.8"
    sample_domain = "virustotal.com"

    # File hash example
    res_file = vt_lookup_ioc(VT_API_KEY, "fb1ac9f45fb6acb372c26d9f53171373ee42774d")
    print("\n=== FILE Lookup ===")
    print(json.dumps(res_file, indent=2))

    # IP example
    #res_ip = vt_lookup_ioc(VT_API_KEY, ip_to_check)
    #print("\n=== IP Lookup ===")
    #print(json.dumps(res_ip, indent=2))

    # Domain example
    #res_domain = vt_lookup_ioc(VT_API_KEY, sample_domain)
    #print("\n=== Domain Lookup ===")
    #print(json.dumps(res_domain, indent=2))

"""
    # VirusTotal lookups
    vt_hash_result = vt_lookup_hash(VT_API_KEY, hash_to_check)
    vt_ip_result = vt_lookup_ip(VT_API_KEY, ip_to_check)
    vt_domain_result = vt_lookup_domain(VT_API_KEY, domain_to_check)

    # OTX lookups
    otx_hash_result = otx_lookup_hash(OTX_API_KEY, hash_to_check)
    otx_ip_result = otx_lookup_ip(OTX_API_KEY, ip_to_check)
    otx_domain_result = otx_lookup_domain(OTX_API_KEY, domain_to_check)

    # Print out JSON results
    print("VirusTotal Hash Result:")
    print(json.dumps(vt_hash_result, indent=2))

    print("\nVirusTotal IP Result:")
    print(json.dumps(vt_ip_result, indent=2))

    print("\nVirusTotal Domain Result:")
    print(json.dumps(vt_domain_result, indent=2))

    print("\nOTX Hash Result:")
    print(json.dumps(otx_hash_result, indent=2))

    print("\nOTX IP Result:")
    print(json.dumps(otx_ip_result, indent=2))

    print("\nOTX Domain Result:")
    print(json.dumps(otx_domain_result, indent=2))
"""

def abuseipdb_lookup(api_key: str, ip_address: str) -> Dict[str, Any]:
    """
    Recherche d'information sur une IP via AbuseIPDB
    """
    if not api_key:
        return {"ip": ip_address, "error": "No API key provided", "source": "AbuseIPDB"}
    
    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {
        'Accept': 'application/json',
        'Key': api_key
    }
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': '90',
        'verbose': ''
    }
    
    try:
        response = requests.get(url, headers=headers, params=params)
        response.raise_for_status()
        data = response.json()
        
        return {
            "ip": ip_address,
            "source": "AbuseIPDB",
            "abuse_confidence_score": data.get('data', {}).get('abuseConfidenceScore', 0),
            "country": data.get('data', {}).get('countryCode', 'Unknown'),
            "is_whitelisted": data.get('data', {}).get('isWhitelisted', False),
            "total_reports": data.get('data', {}).get('totalReports', 0),
            "last_reported": data.get('data', {}).get('lastReportedAt', 'Never'),
            "malicious": data.get('data', {}).get('abuseConfidenceScore', 0) > 50
        }
    except Exception as e:
        return {
            "ip": ip_address,
            "error": str(e),
            "source": "AbuseIPDB"
        }

def shodan_lookup(api_key: str, ip_address: str) -> Dict[str, Any]:
    """
    Recherche d'information sur une IP via Shodan
    """
    if not api_key:
        return {"ip": ip_address, "error": "No API key provided", "source": "Shodan"}
    
    url = f'https://api.shodan.io/shodan/host/{ip_address}'
    params = {'key': api_key}
    
    try:
        response = requests.get(url, params=params)
        response.raise_for_status()
        data = response.json()
        
        return {
            "ip": ip_address,
            "source": "Shodan",
            "organization": data.get('org', 'Unknown'),
            "operating_system": data.get('os', 'Unknown'),
            "ports": data.get('ports', []),
            "hostnames": data.get('hostnames', []),
            "vulnerabilities": data.get('vulns', []),
            "tags": data.get('tags', []),
            "last_update": data.get('last_update', 'Unknown'),
            "malicious": bool(data.get('vulns', []))  # Si vulns existe, considéré comme risqué
        }
    except Exception as e:
        return {
            "ip": ip_address,
            "error": str(e),
            "source": "Shodan"
        }

def hybrid_analysis_lookup(api_key: str, file_hash: str) -> Dict[str, Any]:
    """
    Recherche d'analyse de malware via Hybrid Analysis
    """
    if not api_key:
        return {"hash": file_hash, "error": "No API key provided", "source": "Hybrid Analysis"}
    
    url = f'https://www.hybrid-analysis.com/api/v2/search/hash'
    headers = {
        'api-key': api_key,
        'accept': 'application/json',
        'User-Agent': 'SOC-Agent'
    }
    data = {'hash': file_hash}
    
    try:
        response = requests.post(url, headers=headers, data=data)
        response.raise_for_status()
        results = response.json()
        
        if results:
            result = results[0]  # Premier résultat
            return {
                "hash": file_hash,
                "source": "Hybrid Analysis",
                "verdict": result.get('verdict', 'Unknown'),
                "threat_score": result.get('threat_score', 0),
                "av_detect": result.get('av_detect', 0),
                "vx_family": result.get('vx_family', 'Unknown'),
                "environment": result.get('environment_description', 'Unknown'),
                "malicious": result.get('verdict', '').lower() in ['malicious', 'suspicious']
            }
        return {
            "hash": file_hash,
            "source": "Hybrid Analysis",
            "error": "No results found"
        }
    except Exception as e:
        return {
            "hash": file_hash,
            "error": str(e),
            "source": "Hybrid Analysis"
        }

def _calculate_confidence_score(results: Dict[str, Any]) -> float:
    """
    Calcule un score de confiance basé sur les résultats de plusieurs sources
    """
    scores = []
    
    for source, data in results.items():
        if isinstance(data, dict) and 'malicious' in data and not data.get('error'):
            if source == 'virustotal' and 'malicious_count' in data:
                malicious_count = data.get('malicious_count', 0)
                benign_count = data.get('benign_count', 0)
                total = malicious_count + benign_count
                
                # Vérifier que le total n'est pas 0
                if total > 0:
                    scores.append(malicious_count / total)
                else:
                    scores.append(0.0)
                    
            elif source == 'abuseipdb' and 'abuse_confidence_score' in data:
                score = data.get('abuse_confidence_score', 0)
                if isinstance(score, (int, float)):  # Vérifier le type
                    scores.append(score / 100)
                    
            elif source == 'hybrid_analysis' and 'threat_score' in data:
                score = data.get('threat_score', 0)
                if isinstance(score, (int, float)):  # Vérifier le type
                    scores.append(score / 100)
                    
            elif data.get('malicious'):
                scores.append(1.0)
            else:
                scores.append(0.0)
    
    return sum(scores) / len(scores) if scores else 0.0

def enriched_ioc_lookup(ioc: str, api_keys: Dict[str, str] = None) -> Dict[str, Any]:
    """
    Fonction unifiée qui utilise plusieurs sources pour enrichir un IOC
    Version améliorée avec gestion des erreurs de quota et whitelist
    """
    # Si aucune clé API n'est fournie, utilise les clés par défaut
    if api_keys is None:
        api_keys = {
            'virustotal': VT_API_KEY,
            'abuseipdb': ABUSEIPDB_API_KEY,
            'shodan': SHODAN_API_KEY,
            'hybrid_analysis': HYBRID_ANALYSIS_API_KEY
        }
    
    results = {}
    ioc_type = _detect_ioc_type(ioc)
    
    if not ioc or not isinstance(ioc, str):
        return {
            "ioc": ioc,
            "error": "Invalid IOC format",
            "sources": {}
        }
    
    # Nettoyer l'IOC
    ioc = ioc.strip().lower()
    
    # NOUVEAU : Whitelist d'IOCs légitimes pour éviter les lookups inutiles
    LEGITIMATE_IOCS = {
        # Domaines CDN et services légitimes
        'stripecdn.com', 'stripe.com', 'stripe-images.stripecdn.com',
        's.alicdn.com', 'alibaba.com', 'alicdn.com',
        'googleapis.com', 'gstatic.com', 'google.com',
        'cloudflare.com', 'cloudflareinsights.com',
        'akamaihd.net', 'akamaized.net',
        'amazonaws.com', 'aws.amazon.com', 'cloudfront.net',
        'azure.com', 'azurewebsites.net', 'microsoft.com',
        'anthropic.com', 'claude.ai',
        'openai.com', 'chatgpt.com',
        # Services de paiement
        'paypal.com', 'paypalobjects.com',
        'square.com', 'squareup.com',
        # Services email
        'sendgrid.net', 'sendgrid.com',
        'mailchimp.com', 'list-manage.com',
        'sendinblue.com', 'brevo.com',
        # Réseaux sociaux
        'facebook.com', 'fbcdn.net',
        'twitter.com', 'twimg.com',
        'linkedin.com', 'licdn.com',
        'instagram.com', 'cdninstagram.com',
        # Autres services légitimes
        'github.com', 'githubusercontent.com',
        'stackoverflow.com', 'sstatic.net',
        'youtube.com', 'ytimg.com',
        'apple.com', 'icloud.com',
        'samsung.com', 'samsungcloud.com'
    }
    
    # Vérifier si c'est un IOC légitime connu
    if ioc_type == "domain":
        # Vérifier le domaine exact et les sous-domaines
        for legit_domain in LEGITIMATE_IOCS:
            if ioc == legit_domain or ioc.endswith('.' + legit_domain):
                logger.info(f"IOC {ioc} is whitelisted as legitimate service")
                return {
                    "ioc": ioc,
                    "ioc_type": ioc_type,
                    "sources": {
                        "whitelist": {
                            "malicious": False,
                            "reputation": "Known legitimate service",
                            "confidence_score": 0.0,
                            "whitelisted": True,
                            "details": f"Part of {legit_domain} infrastructure"
                        }
                    },
                    "overall_malicious": False,
                    "confidence_score": 0.0,
                    "whitelisted": True
                }
    
    # VirusTotal avec gestion d'erreur améliorée
    if api_keys.get('virustotal'):
        try:
            results['virustotal'] = vt_lookup_ioc(api_keys['virustotal'], ioc)
        except Exception as e:
            error_str = str(e)
            if "QuotaExceededError" in error_str or "quota" in error_str.lower():
                logger.warning(f"VirusTotal quota exceeded for {ioc}")
                results['virustotal'] = {
                    "error": "Quota exceeded",
                    "malicious": False,
                    "fallback": True,
                    "message": "VirusTotal API quota exceeded, using other sources"
                }
            elif "403" in error_str or "forbidden" in error_str.lower():
                logger.warning(f"VirusTotal access forbidden for {ioc}")
                results['virustotal'] = {
                    "error": "Access forbidden",
                    "malicious": False,
                    "fallback": True,
                    "message": "VirusTotal API access issue"
                }
            else:
                logger.error(f"VirusTotal error for {ioc}: {error_str}")
                results['virustotal'] = {
                    "error": str(e),
                    "malicious": False,
                    "fallback": True
                }
    
    # AbuseIPDB pour les IPs
    if ioc_type == "ip" and api_keys.get('abuseipdb'):
        try:
            results['abuseipdb'] = abuseipdb_lookup(api_keys['abuseipdb'], ioc)
        except Exception as e:
            logger.error(f"AbuseIPDB error for {ioc}: {str(e)}")
            results['abuseipdb'] = {
                "error": str(e),
                "malicious": False
            }
    
    # Shodan pour les IPs
    if ioc_type == "ip" and api_keys.get('shodan'):
        try:
            results['shodan'] = shodan_lookup(api_keys['shodan'], ioc)
        except Exception as e:
            logger.error(f"Shodan error for {ioc}: {str(e)}")
            results['shodan'] = {
                "error": str(e),
                "malicious": False
            }
    
    # Hybrid Analysis pour les hashs
    if ioc_type == "file" and api_keys.get('hybrid_analysis'):
        try:
            results['hybrid_analysis'] = hybrid_analysis_lookup(api_keys['hybrid_analysis'], ioc)
        except Exception as e:
            logger.error(f"Hybrid Analysis error for {ioc}: {str(e)}")
            results['hybrid_analysis'] = {
                "error": str(e),
                "malicious": False
            }
    
    # Calculer le score de confiance même avec des sources manquantes
    successful_sources = [src for src in results if not results[src].get('error')]
    failed_sources = [src for src in results if results[src].get('error')]
    
    # Agrégation des résultats
    aggregated = {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "sources": results,
        "overall_malicious": any(
            src.get('malicious', False) 
            for src in results.values() 
            if not src.get('error')
        ),
        "confidence_score": _calculate_confidence_score(results),
        "sources_checked": len(successful_sources),
        "sources_failed": len(failed_sources),
        "whitelisted": False
    }
    
    # Si toutes les sources ont échoué mais c'est un domaine connu
    if len(failed_sources) == len(results) and ioc_type == "domain":
        # Faire une vérification basique de réputation
        known_good_tlds = ['.com', '.org', '.net', '.edu', '.gov']
        if any(ioc.endswith(tld) for tld in known_good_tlds):
            # Vérifier si c'est un domaine qui semble légitime
            suspicious_keywords = ['phishing', 'malware', 'virus', 'trojan', 'hack']
            if not any(keyword in ioc for keyword in suspicious_keywords):
                aggregated["confidence_score"] = 0.1  # Faible confiance mais pas malveillant
                aggregated["note"] = "Could not verify due to API limits, but domain appears legitimate"
    
    return aggregated