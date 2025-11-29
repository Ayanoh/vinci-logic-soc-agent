# tool_opensearch.py
# VERSION COMPLÈTEMENT CORRIGÉE - Tous les champs .keyword sont utilisés correctement

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from opensearchpy import OpenSearch

# Configuration du logging
logger = logging.getLogger(__name__)

# Configuration OpenSearch (à adapter selon votre environnement)
OPENSEARCH_HOST = 'localhost'
OPENSEARCH_PORT = 9200
OPENSEARCH_USER = ''  # Si authentification nécessaire
OPENSEARCH_PASSWORD = ''  # Si authentification nécessaire

def get_security_indices() -> str:
    """
    Retourne la liste des indices de sécurité à utiliser
    Évite les indices système qui n'ont pas @timestamp
    """
    security_indices = [
        "soc-test-data",      # Données de test
        "winlogbeat-*",       # Logs Windows
        "filebeat-*",         # Logs généraux
        "auditbeat-*",        # Logs d'audit
        "packetbeat-*",       # Logs réseau
        "logstash-*"          # Logstash
    ]
    return ",".join(security_indices)

class WindowsOpenSearchClient:
    """Client OpenSearch pour les requêtes Windows avec gestion améliorée des connexions"""
    
    def __init__(self):
        # Configuration avec pool de connexions augmenté
        self.client = OpenSearch(
            hosts=[{'host': OPENSEARCH_HOST, 'port': OPENSEARCH_PORT}],
            http_auth=(OPENSEARCH_USER, OPENSEARCH_PASSWORD) if OPENSEARCH_USER else None,
            use_ssl=False,
            verify_certs=False,
            ssl_show_warn=False,
            # Nouvelles configurations pour éviter les problèmes de pool
            max_retries=3,
            retry_on_timeout=True,
            timeout=30,
            pool_maxsize=10,  # Augmente la taille du pool de connexions
            max_overflow=5    # Permet de créer des connexions supplémentaires si nécessaire
        )
        
    def search(self, query: Dict[str, Any], index: str = "soc-test-data,winlogbeat-*") -> Dict[str, Any]:
        """Exécute une recherche dans OpenSearch"""
        try:
            response = self.client.search(index=index, body=query)
            return response
        except Exception as e:
            logger.error(f"Erreur OpenSearch: {e}")
            return {"error": str(e)}

def get_keyword_field(field_name: str) -> str:
    """
    Retourne le nom du champ keyword pour éviter les erreurs d'agrégation.
    
    Cette fonction est cruciale car OpenSearch utilise deux types de champs :
    - text : pour la recherche full-text (comme "malware detected")
    - keyword : pour les agrégations et filtres exacts (comme grouper par IP)
    
    Args:
        field_name (str): Nom du champ (ex: "source.ip")
        
    Returns:
        str: Nom du champ keyword (ex: "source.ip.keyword")
    """
    # Mapping basé sur les champs disponibles dans ton OpenSearch
    keyword_fields = {
        "source.ip": "source.ip.keyword",
        "destination.ip": "destination.ip.keyword", 
        "host.name": "host.name.keyword",
        "user.name": "user.name.keyword",
        "process.name": "process.name.keyword",
        "process.command_line": "process.command_line.keyword",
        "process.parent.name": "process.parent.name.keyword",
        "process.working_directory": "process.working_directory.keyword",
        "process.hash.sha1": "process.hash.sha1.keyword",
        "event.code": "event.code.keyword",
        "event.action": "event.action.keyword",
        "event.category": "event.category.keyword",
        "event.provider": "event.provider.keyword",
        "winlog.event_data.TargetUserName": "winlog.event_data.TargetUserName.keyword",
        "winlog.event_data.LogonType": "winlog.event_data.LogonType.keyword",
        "winlog.event_data.IpAddress": "winlog.event_data.IpAddress.keyword",
        "winlog.provider_name": "winlog.provider_name.keyword",
        "network.protocol": "network.protocol.keyword",
        "network.connection.state": "network.connection.state.keyword",
        "network.direction": "network.direction.keyword"
    }
    
    return keyword_fields.get(field_name, field_name)

def _get_logon_type_name(logon_type: str) -> str:
    """Convertit le type de logon Windows en nom lisible"""
    logon_types = {
        "2": "Interactive (Console)",
        "3": "Network",
        "4": "Batch",
        "5": "Service",
        "7": "Unlock",
        "8": "NetworkCleartext",
        "9": "NewCredentials",
        "10": "RemoteInteractive (RDP)",
        "11": "CachedInteractive"
    }
    return logon_types.get(str(logon_type), f"Type {logon_type}")

# FONCTION 1 CORRIGÉE: win_get_logged_users_on_host
def win_get_logged_users_on_host(hostname: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    Récupère tous les utilisateurs qui se sont connectés sur un hôte Windows spécifique.
    
    Cette fonction analyse les Event ID Windows suivants :
    - 4624 : Connexion réussie
    - 4625 : Connexion échouée
    - 4634 : Déconnexion
    
    Args:
        hostname (str): Nom de l'hôte Windows à analyser
        time_range (str): Période de recherche (ex: "1h", "24h", "7d", "30d")
        
    Returns:
        Dict contenant les utilisateurs et leurs détails de connexion
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7),
        '30d': timedelta(days=30)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(days=7))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Construire la requête OpenSearch
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start_time,
                                "lte": "now"
                            }
                        }
                    },
                    {
                        "match": {
                            get_keyword_field("host.name"): hostname  # CORRIGÉ: utilise .keyword
                        }
                    },
                    {
                        "terms": {
                            get_keyword_field("event.code"): ["4624", "4625", "4634"]  # CORRIGÉ
                        }
                    }
                ]
            }
        },
        "aggs": {
            "users": {
                "terms": {
                    "field": get_keyword_field("winlog.event_data.TargetUserName"),  # CORRIGÉ
                    "size": 100
                },
                "aggs": {
                    "logon_types": {
                        "terms": {
                            "field": get_keyword_field("winlog.event_data.LogonType")  # CORRIGÉ
                        }
                    },
                    "source_ips": {
                        "terms": {
                            "field": get_keyword_field("winlog.event_data.IpAddress"),  # CORRIGÉ
                            "size": 20
                        }
                    },
                    "event_types": {
                        "terms": {
                            "field": get_keyword_field("event.code")  # CORRIGÉ
                        }
                    },
                    "first_seen": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "last_seen": {
                        "max": {
                            "field": "@timestamp"
                        }
                    }
                }
            }
        },
        "size": 0  # On ne veut que les agrégations, pas les documents
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "hostname": hostname,
            "time_range": time_range
        }
    
    # Parser les résultats
    users_data = []
    system_accounts = ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "DWM-2", "UMFD-1", "UMFD-2", "ANONYMOUS LOGON"]
    
    for user_bucket in result.get("aggregations", {}).get("users", {}).get("buckets", []):
        username = user_bucket["key"]
        
        # Filtrer les comptes système
        if username and username.upper() not in system_accounts:
            # Compter les types d'événements
            event_counts = {}
            for event in user_bucket["event_types"]["buckets"]:
                event_code = event["key"]
                if event_code == "4624":
                    event_counts["successful_logons"] = event["doc_count"]
                elif event_code == "4625":
                    event_counts["failed_logons"] = event["doc_count"]
                elif event_code == "4634":
                    event_counts["logoffs"] = event["doc_count"]
            
            # Formater les types de connexion
            logon_types = {}
            for lt in user_bucket["logon_types"]["buckets"]:
                logon_type_name = _get_logon_type_name(lt["key"])
                logon_types[logon_type_name] = lt["doc_count"]
            
            # Extraire les IPs sources
            source_ips = []
            for ip in user_bucket["source_ips"]["buckets"]:
                if ip["key"] and ip["key"] != "-" and ip["key"] != "::1":
                    source_ips.append(ip["key"])
            
            user_info = {
                "username": username,
                "total_events": user_bucket["doc_count"],
                "event_counts": event_counts,
                "logon_types": logon_types,
                "source_ips": source_ips,
                "first_seen": user_bucket["first_seen"]["value_as_string"],
                "last_seen": user_bucket["last_seen"]["value_as_string"]
            }
            
            users_data.append(user_info)
    
    # Récupérer les connexions récentes (dernière heure)
    recent_query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": "now-1h"
                            }
                        }
                    },
                    {
                        "match": {
                            get_keyword_field("host.name"): hostname  # CORRIGÉ
                        }
                    },
                    {
                        "term": {
                            get_keyword_field("event.code"): "4624"  # CORRIGÉ
                        }
                    }
                ]
            }
        },
        "size": 10,
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": ["@timestamp", "winlog.event_data.TargetUserName", "winlog.event_data.LogonType", "winlog.event_data.IpAddress"]
    }
    
    recent_result = client.search(recent_query)
    recent_logons = []
    
    if "hits" in recent_result and "hits" in recent_result["hits"]:
        for hit in recent_result["hits"]["hits"]:
            source = hit["_source"]
            event_data = source.get("winlog", {}).get("event_data", {})
            
            recent_logons.append({
                "timestamp": source.get("@timestamp"),
                "username": event_data.get("TargetUserName"),
                "logon_type": _get_logon_type_name(event_data.get("LogonType", "")),
                "source_ip": event_data.get("IpAddress", "Local")
            })
    
    # Trier les utilisateurs par nombre d'événements
    users_data.sort(key=lambda x: x["total_events"], reverse=True)
    
    return {
        "success": True,
        "hostname": hostname,
        "time_range": time_range,
        "total_unique_users": len(users_data),
        "users": users_data,
        "recent_logons": recent_logons,
        "summary": f"Found {len(users_data)} unique users logged on {hostname} in the last {time_range}"
    }

# FONCTION 2 CORRIGÉE: win_get_user_logged_on_hosts
def win_get_user_logged_on_hosts(username: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    Trouve tous les hôtes Windows où un utilisateur spécifique s'est connecté.
    
    Cette fonction est l'inverse de la précédente : au lieu de chercher tous les utilisateurs
    sur un hôte, elle cherche tous les hôtes où un utilisateur s'est connecté.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7),
        '30d': timedelta(days=30)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(days=7))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Construire la requête OpenSearch
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start_time,
                                "lte": "now"
                            }
                        }
                    },
                    {
                        "match": {
                            get_keyword_field("winlog.event_data.TargetUserName"): username  # CORRIGÉ
                        }
                    },
                    {
                        "term": {
                            get_keyword_field("event.code"): "4624"  # CORRIGÉ - Connexion réussie uniquement
                        }
                    }
                ],
                "must_not": [
                    {
                        "terms": {
                            get_keyword_field("winlog.event_data.LogonType"): ["0", "5"]  # CORRIGÉ - Exclure System et Service logons
                        }
                    }
                ]
            }
        },
        "aggs": {
            "hosts": {
                "terms": {
                    "field": get_keyword_field("host.name"),  # CORRIGÉ
                    "size": 200  # Augmenté pour capturer plus d'hôtes
                },
                "aggs": {
                    "logon_types": {
                        "terms": {
                            "field": get_keyword_field("winlog.event_data.LogonType")  # CORRIGÉ
                        }
                    },
                    "source_ips": {
                        "terms": {
                            "field": get_keyword_field("winlog.event_data.IpAddress"),  # CORRIGÉ
                            "size": 10
                        }
                    },
                    "first_logon": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "last_logon": {
                        "max": {
                            "field": "@timestamp"
                        }
                    },
                    "logon_count": {
                        "value_count": {
                            "field": "@timestamp"
                        }
                    }
                }
            }
        },
        "size": 0
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les résultats
    hosts_data = []
    rdp_hosts = []
    network_logon_hosts = []
    
    for host_bucket in result.get("aggregations", {}).get("hosts", {}).get("buckets", []):
        hostname = host_bucket["key"]
        
        # Analyser les types de connexion
        logon_types = {}
        has_rdp = False
        has_network = False
        
        for lt in host_bucket["logon_types"]["buckets"]:
            logon_type = lt["key"]
            logon_type_name = _get_logon_type_name(logon_type)
            count = lt["doc_count"]
            logon_types[logon_type_name] = count
            
            # Détecter RDP et connexions réseau
            if logon_type == "10":
                has_rdp = True
                rdp_hosts.append(hostname)
            elif logon_type == "3":
                has_network = True
                network_logon_hosts.append(hostname)
        
        # Extraire les IPs sources
        source_ips = []
        for ip in host_bucket["source_ips"]["buckets"]:
            if ip["key"] and ip["key"] not in ["-", "::1", "127.0.0.1"]:
                source_ips.append(ip["key"])
        
        host_info = {
            "hostname": hostname,
            "total_logons": host_bucket["doc_count"],
            "logon_count": int(host_bucket["logon_count"]["value"]),
            "logon_types": logon_types,
            "source_ips": source_ips,
            "first_logon": host_bucket["first_logon"]["value_as_string"],
            "last_logon": host_bucket["last_logon"]["value_as_string"],
            "has_rdp": has_rdp,
            "has_network_logon": has_network
        }
        
        hosts_data.append(host_info)
    
    # Identifier les patterns suspects
    suspicious_patterns = []
    
    # 1. Trop d'hôtes différents (possible mouvement latéral)
    if len(hosts_data) > 10:
        suspicious_patterns.append({
            "pattern": "Excessive Host Access",
            "description": f"User logged on to {len(hosts_data)} different hosts - possible lateral movement",
            "severity": "HIGH"
        })
    elif len(hosts_data) > 5:
        suspicious_patterns.append({
            "pattern": "Multiple Host Access",
            "description": f"User logged on to {len(hosts_data)} different hosts",
            "severity": "MEDIUM"
        })
    
    # 2. Connexions RDP multiples
    if len(rdp_hosts) > 3:
        suspicious_patterns.append({
            "pattern": "Multiple RDP Sessions",
            "description": f"RDP connections detected to {len(rdp_hosts)} hosts: {', '.join(rdp_hosts[:5])}",
            "severity": "HIGH"
        })
    
    # Trier les hôtes par nombre de connexions
    hosts_data.sort(key=lambda x: x["total_logons"], reverse=True)
    
    # Créer un résumé des accès
    access_summary = {
        "total_hosts": len(hosts_data),
        "rdp_hosts_count": len(rdp_hosts),
        "network_logon_hosts_count": len(network_logon_hosts)
    }
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_hosts": len(hosts_data),
        "hosts": hosts_data,
        "access_summary": access_summary,
        "suspicious_patterns": suspicious_patterns,
        "summary": f"User {username} logged on to {len(hosts_data)} hosts in the last {time_range}"
    }

# FONCTION 3 CORRIGÉE: win_get_process_cmdlines_user
def win_get_process_cmdlines_user(username: str, time_range: str = "24h", suspicious_only: bool = False) -> Dict[str, Any]:
    """
    Récupère toutes les lignes de commande exécutées par un utilisateur Windows spécifique.
    
    Cette fonction analyse les événements de création de processus (Event ID 4688 et Sysmon Event ID 1)
    pour tracer toutes les commandes exécutées par un utilisateur.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(hours=24))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Liste des processus suspects à surveiller
    suspicious_processes = [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "rundll32.exe",
        "regsvr32.exe", "mshta.exe", "cscript.exe", "wscript.exe",
        "net.exe", "net1.exe", "sc.exe", "reg.exe", "schtasks.exe",
        "vssadmin.exe", "bcdedit.exe", "wbadmin.exe", "certutil.exe",
        "bitsadmin.exe", "at.exe", "psexec.exe", "procdump.exe",
        "mimikatz.exe", "lazagne.exe", "rubeus.exe", "bloodhound.exe"
    ]
    
    # Construire la requête de base
    must_conditions = [
        {
            "range": {
                "@timestamp": {
                    "gte": start_time,
                    "lte": "now"
                }
            }
        },
        {
            "multi_match": {
                "query": username,
                "fields": [get_keyword_field("user.name"), "winlog.event_data.SubjectUserName", "winlog.event_data.User"]
            }
        },
        {
            "exists": {
                "field": get_keyword_field("process.command_line")  # CORRIGÉ
            }
        }
    ]
    
    # Filtre pour Event ID Windows ou Sysmon
    must_conditions.append({
        "bool": {
            "should": [
                {"term": {get_keyword_field("event.code"): "4688"}},  # CORRIGÉ - Windows Security Log
                {"term": {get_keyword_field("event.code"): "1"}},     # CORRIGÉ - Sysmon Process Create
                {"term": {get_keyword_field("event.action"): "process-created"}}  # CORRIGÉ - Format générique
            ]
        }
    })
    
    # Si suspicious_only, ajouter un filtre sur les processus suspects
    if suspicious_only:
        must_conditions.append({
            "terms": {
                get_keyword_field("process.name"): suspicious_processes  # CORRIGÉ
            }
        })
    
    query = {
        "query": {
            "bool": {
                "must": must_conditions
            }
        },
        "aggs": {
            "process_names": {
                "terms": {
                    "field": get_keyword_field("process.name"),  # CORRIGÉ
                    "size": 50
                }
            },
            "hosts": {
                "terms": {
                    "field": get_keyword_field("host.name"),  # CORRIGÉ
                    "size": 20
                }
            }
        },
        "size": 500,  # Récupérer jusqu'à 500 événements
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "host.name",
            "process.name",
            "process.command_line",
            "process.pid",
            "process.parent.name",
            "process.parent.command_line",
            "process.working_directory",
            "user.name"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les résultats
    processes = []
    suspicious_commands = []
    
    # Mots-clés suspects dans les lignes de commande
    suspicious_keywords = [
        # Techniques d'évasion
        "-bypass", "-noprofile", "-windowstyle hidden", "-enc", "-encodedcommand",
        
        # Téléchargement
        "invoke-webrequest", "downloadstring", "downloadfile", "wget", "curl",
        "bitsadmin /transfer", "certutil -urlcache",
        
        # Exécution de code
        "invoke-expression", "iex", "invoke-command", "start-process",
        ".downloadstring(", ".downloadfile(",
        
        # Encodage/Obfuscation
        "base64", "frombase64string", "convertto-securestring",
        "[system.convert]::", "gzipstream", "decompress",
        
        # Découverte réseau
        "net user", "net group", "net localgroup", "whoami", "quser",
        "net view", "net share", "netstat", "ipconfig", "arp -a",
        "nslookup", "systeminfo", "tasklist", "query user",
        
        # Escalade de privilèges
        "runas", "elevate", "bypass uac", "alwaysinstallelevated",
        
        # Accès credentials
        "sekurlsa", "lsadump", "hashdump", "credential",
        "get-credential", "export-pfxcertificate",
        
        # Persistence
        "schtasks /create", "reg add", "new-service", "startup",
        "hklm\\software\\microsoft\\windows\\currentversion\\run",
        
        # Exfiltration
        "compress-archive", "7z.exe", "rar.exe", "zip.exe",
        
        # URLs suspectes
        "http://", "https://", "ftp://", "\\\\", "smb://",
        
        # Autres
        "disable-windowsdefender", "uninstall-windowsfeature",
        "stop-service", "remove-item", "clear-eventlog"
    ]
    
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        
        process_info = {
            "timestamp": source.get("@timestamp"),
            "hostname": source.get("host", {}).get("name"),
            "process_name": source.get("process", {}).get("name"),
            "command_line": source.get("process", {}).get("command_line"),
            "pid": source.get("process", {}).get("pid"),
            "parent_name": source.get("process", {}).get("parent", {}).get("name"),
            "parent_command_line": source.get("process", {}).get("parent", {}).get("command_line"),
            "working_directory": source.get("process", {}).get("working_directory"),
            "user": source.get("user", {}).get("name")
        }
        
        # Vérifier si la commande est suspecte
        is_suspicious = False
        suspicious_reasons = []
        
        process_name_lower = (process_info.get("process_name") or "").lower()
        command_line_lower = (process_info.get("command_line") or "").lower()
        
        # 1. Vérifier si c'est un processus suspect
        if process_name_lower in [p.lower() for p in suspicious_processes]:
            is_suspicious = True
            suspicious_reasons.append(f"Suspicious process: {process_info['process_name']}")
        
        # 2. Vérifier les mots-clés suspects dans la ligne de commande
        for keyword in suspicious_keywords:
            if keyword.lower() in command_line_lower:
                is_suspicious = True
                suspicious_reasons.append(f"Contains suspicious keyword: {keyword}")
                break
        
        # 3. Vérifier les patterns spécifiques
        # PowerShell encodé
        if "powershell" in process_name_lower and any(enc in command_line_lower for enc in ["-enc", "-e ", "-encodedcommand"]):
            is_suspicious = True
            suspicious_reasons.append("Encoded PowerShell command")
        
        # Téléchargement via certutil
        if "certutil" in process_name_lower and "urlcache" in command_line_lower:
            is_suspicious = True
            suspicious_reasons.append("CertUtil used for downloading")
        
        # WMIC avec commande distante
        if "wmic" in process_name_lower and "/node:" in command_line_lower:
            is_suspicious = True
            suspicious_reasons.append("WMIC remote execution")
        
        # Ajout à la liste appropriée
        processes.append(process_info)
        
        if is_suspicious:
            suspicious_commands.append({
                **process_info,
                "suspicious_reasons": suspicious_reasons
            })
    
    # Créer le résumé des processus
    process_summary = {}
    for bucket in result.get("aggregations", {}).get("process_names", {}).get("buckets", []):
        process_summary[bucket["key"]] = bucket["doc_count"]
    
    # Résumé des hôtes
    host_summary = {}
    for bucket in result.get("aggregations", {}).get("hosts", {}).get("buckets", []):
        host_summary[bucket["key"]] = bucket["doc_count"]
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_processes": len(processes),
        "unique_processes": len(process_summary),
        "process_summary": dict(sorted(process_summary.items(), key=lambda x: x[1], reverse=True)[:10]),
        "host_summary": host_summary,
        "processes": processes[:100],  # Limiter à 100 pour ne pas surcharger
        "suspicious_commands": suspicious_commands,
        "suspicious_count": len(suspicious_commands),
        "summary": f"Found {len(processes)} processes executed by {username}, {len(suspicious_commands)} suspicious"
    }

# FONCTION 4 CORRIGÉE: win_get_process_cmdlines_host
def win_get_process_cmdlines_host(hostname: str, time_range: str = "24h", process_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Récupère toutes les lignes de commande exécutées sur un hôte Windows spécifique.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(hours=24))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Construire la requête de base
    must_conditions = [
        {
            "range": {
                "@timestamp": {
                    "gte": start_time,
                    "lte": "now"
                }
            }
        },
        {
            "match": {
                get_keyword_field("host.name"): hostname  # CORRIGÉ
            }
        },
        {
            "exists": {
                "field": get_keyword_field("process.command_line")  # CORRIGÉ
            }
        }
    ]
    
    # Ajouter le filtre de processus si spécifié
    if process_name:
        must_conditions.append({
            "match": {
                get_keyword_field("process.name"): process_name  # CORRIGÉ
            }
        })
    
    # Filtre pour Event ID Windows ou Sysmon
    must_conditions.append({
        "bool": {
            "should": [
                {"term": {get_keyword_field("event.code"): "4688"}},  # CORRIGÉ - Windows Security Log
                {"term": {get_keyword_field("event.code"): "1"}},     # CORRIGÉ - Sysmon Process Create
                {"term": {get_keyword_field("event.action"): "process-created"}}  # CORRIGÉ
            ]
        }
    })
    
    query = {
        "query": {
            "bool": {
                "must": must_conditions
            }
        },
        "aggs": {
            "process_names": {
                "terms": {
                    "field": get_keyword_field("process.name"),  # CORRIGÉ
                    "size": 50
                },
                "aggs": {
                    "users": {
                        "terms": {
                            "field": get_keyword_field("user.name"),  # CORRIGÉ
                            "size": 10
                        }
                    },
                    "sample_cmdline": {
                        "top_hits": {
                            "size": 1,
                            "_source": ["process.command_line"],
                            "sort": [{"@timestamp": {"order": "desc"}}]
                        }
                    },
                    "first_seen": {
                        "min": {"field": "@timestamp"}
                    },
                    "last_seen": {
                        "max": {"field": "@timestamp"}
                    }
                }
            },
            "users": {
                "terms": {
                    "field": get_keyword_field("user.name"),  # CORRIGÉ
                    "size": 20
                },
                "aggs": {
                    "process_count": {
                        "cardinality": {
                            "field": get_keyword_field("process.name")  # CORRIGÉ
                        }
                    }
                }
            },
            "timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 0
                }
            }
        },
        "size": 200,
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "user.name",
            "process.name",
            "process.command_line",
            "process.pid",
            "process.parent.name",
            "process.parent.pid",
            "process.working_directory",
            "process.args"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "hostname": hostname,
            "time_range": time_range
        }
    
    # Parser les résultats détaillés
    processes = []
    suspicious_processes = []
    
    # Processus et patterns suspects
    suspicious_process_names = [
        "powershell.exe", "cmd.exe", "wmic.exe", "mshta.exe", 
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"
    ]
    
    suspicious_patterns = [
        "http://", "https://", "downloadstring", "invoke-expression",
        "-enc", "-encoded", "bypass", "hidden", "base64",
        "mimikatz", "sekurlsa", "hashdump", "procdump"
    ]
    
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        
        process_info = {
            "timestamp": source.get("@timestamp"),
            "user": source.get("user", {}).get("name"),
            "process_name": source.get("process", {}).get("name"),
            "command_line": source.get("process", {}).get("command_line"),
            "pid": source.get("process", {}).get("pid"),
            "parent_name": source.get("process", {}).get("parent", {}).get("name"),
            "parent_pid": source.get("process", {}).get("parent", {}).get("pid"),
            "working_directory": source.get("process", {}).get("working_directory"),
            "args": source.get("process", {}).get("args")
        }
        
        processes.append(process_info)
        
        # Vérifier si le processus est suspect
        process_name_lower = (process_info.get("process_name") or "").lower()
        command_line_lower = (process_info.get("command_line") or "").lower()
        
        is_suspicious = False
        reasons = []
        
        # Vérifier le nom du processus
        if process_name_lower in suspicious_process_names:
            is_suspicious = True
            reasons.append(f"Suspicious process: {process_info['process_name']}")
        
        # Vérifier les patterns dans la ligne de commande
        for pattern in suspicious_patterns:
            if pattern in command_line_lower:
                is_suspicious = True
                reasons.append(f"Contains pattern: {pattern}")
                break
        
        # Vérifier les chemins inhabituels
        if process_info.get("working_directory"):
            wd_lower = process_info["working_directory"].lower()
            if any(path in wd_lower for path in ["\\temp\\", "\\appdata\\", "\\programdata\\"]):
                is_suspicious = True
                reasons.append("Executed from suspicious directory")
        
        if is_suspicious:
            suspicious_processes.append({
                **process_info,
                "reasons": reasons
            })
    
    # Parser les agrégations
    process_summary = []
    for bucket in result.get("aggregations", {}).get("process_names", {}).get("buckets", []):
        process_name = bucket["key"]
        
        # Obtenir un exemple de ligne de commande
        sample_cmdline = ""
        if bucket["sample_cmdline"]["hits"]["hits"]:
            sample_cmdline = bucket["sample_cmdline"]["hits"]["hits"][0]["_source"]["process"]["command_line"]
        
        # Liste des utilisateurs
        users = [u["key"] for u in bucket["users"]["buckets"]]
        
        process_summary.append({
            "process_name": process_name,
            "count": bucket["doc_count"],
            "users": users,
            "sample_command_line": sample_cmdline,
            "first_seen": bucket["first_seen"]["value_as_string"],
            "last_seen": bucket["last_seen"]["value_as_string"]
        })
    
    # Résumé par utilisateur
    user_activity = {}
    for bucket in result.get("aggregations", {}).get("users", {}).get("buckets", []):
        user_activity[bucket["key"]] = {
            "total_processes": bucket["doc_count"],
            "unique_processes": int(bucket["process_count"]["value"])
        }
    
    # Timeline de l'activité
    timeline_summary = {}
    peak_hour = None
    peak_count = 0
    
    for bucket in result.get("aggregations", {}).get("timeline", {}).get("buckets", []):
        hour = datetime.fromisoformat(bucket["key_as_string"].replace("Z", "+00:00")).strftime("%Y-%m-%d %H:00")
        count = bucket["doc_count"]
        timeline_summary[hour] = count
        
        if count > peak_count:
            peak_count = count
            peak_hour = hour
    
    # Trier les résumés
    process_summary.sort(key=lambda x: x["count"], reverse=True)
    
    return {
        "success": True,
        "hostname": hostname,
        "time_range": time_range,
        "total_processes": len(processes),
        "process_summary": process_summary[:20],  # Top 20
        "recent_processes": processes[:50],  # 50 plus récents
        "suspicious_processes": suspicious_processes,
        "suspicious_count": len(suspicious_processes),
        "user_activity": user_activity,
        "timeline_summary": timeline_summary,
        "peak_activity": {
            "hour": peak_hour,
            "count": peak_count
        } if peak_hour else None,
        "summary": f"Found {len(processes)} processes on {hostname}, {len(suspicious_processes)} suspicious"
    }

# FONCTION 5 CORRIGÉE: win_get_process_cmdlines_host_user
def win_get_process_cmdlines_host_user(hostname: str, username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    Récupère les lignes de commande exécutées par un utilisateur spécifique sur un hôte spécifique.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(hours=24))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Requête ciblée host + user
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start_time,
                                "lte": "now"
                            }
                        }
                    },
                    {
                        "match": {
                            get_keyword_field("host.name"): hostname  # CORRIGÉ
                        }
                    },
                    {
                        "multi_match": {
                            "query": username,
                            "fields": [get_keyword_field("user.name"), "winlog.event_data.SubjectUserName"]
                        }
                    },
                    {
                        "exists": {
                            "field": get_keyword_field("process.command_line")  # CORRIGÉ
                        }
                    },
                    {
                        "bool": {
                            "should": [
                                {"term": {get_keyword_field("event.code"): "4688"}},  # CORRIGÉ
                                {"term": {get_keyword_field("event.code"): "1"}},     # CORRIGÉ
                                {"term": {get_keyword_field("event.action"): "process-created"}}  # CORRIGÉ
                            ]
                        }
                    }
                ]
            }
        },
        "aggs": {
            "process_types": {
                "terms": {
                    "field": get_keyword_field("process.name"),  # CORRIGÉ
                    "size": 30
                }
            },
            "hourly_activity": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 0
                }
            },
            "parent_processes": {
                "terms": {
                    "field": get_keyword_field("process.parent.name"),  # CORRIGÉ
                    "size": 20
                }
            }
        },
        "size": 1000,  # Récupérer plus de résultats pour une analyse complète
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "process.name",
            "process.command_line",
            "process.pid",
            "process.parent.name",
            "process.parent.pid",
            "process.parent.command_line",
            "process.working_directory",
            "process.args",
            "process.hash.*"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "hostname": hostname,
            "username": username,
            "time_range": time_range
        }
    
    # Parser les résultats
    processes = []
    process_tree = {}  # Pour construire l'arbre parent-enfant
    timeline = []
    
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        actual_timestamp = source.get("@timestamp")
        
        process_info = {
            "timestamp": source.get("@timestamp"),
            "process_name": source.get("process", {}).get("name"),
            "command_line": source.get("process", {}).get("command_line"),
            "pid": source.get("process", {}).get("pid"),
            "parent_name": source.get("process", {}).get("parent", {}).get("name"),
            "parent_pid": source.get("process", {}).get("parent", {}).get("pid"),
            "parent_command_line": source.get("process", {}).get("parent", {}).get("command_line"),
            "working_directory": source.get("process", {}).get("working_directory"),
            "args": source.get("process", {}).get("args"),
            "hash": source.get("process", {}).get("hash", {})
        }
        
        processes.append(process_info)
        
        # Construire l'arbre de processus
        parent_pid = process_info.get("parent_pid")
        if parent_pid:
            if parent_pid not in process_tree:
                process_tree[parent_pid] = []
            process_tree[parent_pid].append(process_info)
        
        # Créer la timeline
        if len(timeline) < 50:  # Limiter à 50 entrées
            timeline.append({
                "time": process_info["timestamp"],
                "action": f"{process_info['process_name']} started",
                "details": (process_info.get("command_line") or "")[:100] + "..." 
                          if len(process_info.get("command_line", "")) > 100 
                          else process_info.get("command_line", "")
            })
    
    return {
        "success": True,
        "hostname": hostname,
        "username": username,
        "time_range": time_range,
        "total_processes": len(processes),
        "processes": processes,
        "timeline": timeline,
        "process_tree": process_tree,
        "summary": f"User {username} executed {len(processes)} processes on {hostname} in the last {time_range}"
    }

# FONCTION 6 CORRIGÉE: win_get_source_ip_host
def win_get_source_ip_host(hostname: str, time_range: str = "24h", exclude_internal: bool = True) -> Dict[str, Any]:
    """
    VERSION COMPLÈTEMENT CORRIGÉE - Identifie toutes les IPs sources qui se sont connectées à un hôte Windows.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(hours=24))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Construire la requête de base
    must_conditions = [
        {
            "range": {
                "@timestamp": {
                    "gte": start_time,
                    "lte": "now"
                }
            }
        },
        {
            "match": {
                get_keyword_field("host.name"): hostname  # CORRIGÉ
            }
        },
        {
            "exists": {
                "field": get_keyword_field("source.ip")  # CORRIGÉ
            }
        }
    ]
    
    # Sources d'événements à rechercher
    must_conditions.append({
        "bool": {
            "should": [
                # Événements de connexion Windows
                {"terms": {get_keyword_field("event.code"): ["4624", "4625", "5156", "5157"]}},  # CORRIGÉ
                # Événements réseau Sysmon
                {"term": {get_keyword_field("event.code"): "3"}},  # CORRIGÉ
                # Logs de firewall Windows
                {"match": {get_keyword_field("event.provider"): "Microsoft-Windows-Windows Firewall With Advanced Security"}},  # CORRIGÉ
                # Autres sources réseau
                {"exists": {"field": get_keyword_field("network.direction")}}  # CORRIGÉ
            ]
        }
    })
    
    # Exclure les IPs internes si demandé
    must_not_conditions = []
    if exclude_internal:
        must_not_conditions.extend([
            {"prefix": {get_keyword_field("source.ip"): "10."}},      # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.16."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.17."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.18."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.19."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.20."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.21."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.22."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.23."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.24."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.25."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.26."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.27."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.28."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.29."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.30."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "172.31."}},  # CORRIGÉ
            {"prefix": {get_keyword_field("source.ip"): "192.168."}}, # CORRIGÉ
            {"match": {get_keyword_field("source.ip"): "127.0.0.1"}}, # CORRIGÉ
            {"match": {get_keyword_field("source.ip"): "::1"}}        # CORRIGÉ
        ])
    
    query = {
        "query": {
            "bool": {
                "must": must_conditions,
                "must_not": must_not_conditions if must_not_conditions else []
            }
        },
        "aggs": {
            "source_ips": {
                "terms": {
                    "field": get_keyword_field("source.ip"),  # CORRIGÉ
                    "size": 200
                },
                "aggs": {
                    "destination_ports": {
                        "terms": {
                            "field": "destination.port",  # Ce champ est déjà numérique, pas besoin de .keyword
                            "size": 10
                        }
                    },
                    "event_types": {
                        "terms": {
                            "field": get_keyword_field("event.code"),  # CORRIGÉ
                            "size": 10
                        }
                    },
                    "users": {
                        "terms": {
                            "field": get_keyword_field("user.name"),  # CORRIGÉ
                            "size": 5
                        }
                    },
                    "first_seen": {
                        "min": {"field": "@timestamp"}
                    },
                    "last_seen": {
                        "max": {"field": "@timestamp"}
                    },
                    "protocols": {
                        "terms": {
                            "field": get_keyword_field("network.protocol"),  # CORRIGÉ
                            "size": 5
                        }
                    },
                    "connection_states": {
                        "terms": {
                            "field": get_keyword_field("winlog.event_data.LogonType"),  # CORRIGÉ
                            "size": 10
                        }
                    }
                }
            },
            "destination_ports": {
                "terms": {
                    "field": "destination.port",
                    "size": 20
                }
            },
            "event_codes": {
                "terms": {
                    "field": get_keyword_field("event.code"),  # CORRIGÉ
                    "size": 20
                }
            },
            "hourly_connections": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 0
                }
            }
        },
        "size": 0
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "hostname": hostname,
            "time_range": time_range
        }
    
    # Parser les résultats (logique existante maintenue)
    source_ips = []
    suspicious_ips = []
    
    # Ports sensibles à surveiller
    sensitive_ports = {
        22: "SSH",
        23: "Telnet",
        135: "RPC",
        139: "NetBIOS",
        445: "SMB",
        1433: "SQL Server",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        5985: "WinRM HTTP",
        5986: "WinRM HTTPS",
        8080: "HTTP Alt",
        8443: "HTTPS Alt"
    }
    
    for ip_bucket in result.get("aggregations", {}).get("source_ips", {}).get("buckets", []):
        ip = ip_bucket["key"]
        
        # Analyser les ports de destination
        dest_ports = []
        sensitive_port_access = []
        for port_bucket in ip_bucket["destination_ports"]["buckets"]:
            port = port_bucket["key"]
            count = port_bucket["doc_count"]
            dest_ports.append({"port": port, "count": count})
            
            # Vérifier les ports sensibles
            if port in sensitive_ports:
                sensitive_port_access.append({
                    "port": port,
                    "service": sensitive_ports[port],
                    "count": count
                })
        
        # Analyser les types d'événements
        event_types = {}
        failed_logons = 0
        successful_logons = 0
        for event_bucket in ip_bucket["event_types"]["buckets"]:
            event_code = event_bucket["key"]
            count = event_bucket["doc_count"]
            event_types[event_code] = count
            
            if event_code == "4625":
                failed_logons = count
            elif event_code == "4624":
                successful_logons = count
        
        # Utilisateurs ciblés
        target_users = [u["key"] for u in ip_bucket["users"]["buckets"] if u["key"]]
        
        # Types de connexion
        logon_types = []
        for lt_bucket in ip_bucket["connection_states"]["buckets"]:
            if lt_bucket["key"]:
                logon_types.append({
                    "type": _get_logon_type_name(lt_bucket["key"]),
                    "count": lt_bucket["doc_count"]
                })
        
        # Protocoles utilisés
        protocols = [p["key"] for p in ip_bucket["protocols"]["buckets"]]
        
        ip_info = {
            "ip": ip,
            "connection_count": ip_bucket["doc_count"],
            "destination_ports": dest_ports,
            "sensitive_ports_accessed": sensitive_port_access,
            "event_types": event_types,
            "failed_logons": failed_logons,
            "successful_logons": successful_logons,
            "target_users": target_users,
            "logon_types": logon_types,
            "protocols": protocols,
            "first_seen": ip_bucket["first_seen"]["value_as_string"],
            "last_seen": ip_bucket["last_seen"]["value_as_string"]
        }
        
        # Déterminer si l'IP est suspecte
        is_suspicious = False
        suspicious_reasons = []
        
        # 1. Trop d'échecs de connexion
        if failed_logons > 5:
            is_suspicious = True
            suspicious_reasons.append(f"High number of failed logons: {failed_logons}")
        
        # 2. Ratio échec/succès élevé
        if failed_logons > 0 and successful_logons > 0:
            failure_ratio = failed_logons / (failed_logons + successful_logons)
            if failure_ratio > 0.5:
                is_suspicious = True
                suspicious_reasons.append(f"High failure ratio: {failure_ratio:.2%}")
        
        # 3. Accès à des ports sensibles
        if len(sensitive_port_access) > 2:
            is_suspicious = True
            suspicious_reasons.append(f"Accessed {len(sensitive_port_access)} sensitive ports")
        
        # 4. Scan de ports (beaucoup de ports différents)
        if len(dest_ports) > 10:
            is_suspicious = True
            suspicious_reasons.append(f"Port scanning behavior: {len(dest_ports)} different ports")
        
        if is_suspicious:
            ip_info["suspicious"] = True
            ip_info["suspicious_reasons"] = suspicious_reasons
            suspicious_ips.append(ip_info)
        
        source_ips.append(ip_info)
    
    # Résumé des connexions
    connection_summary = {
        "total_connections": sum(ip["connection_count"] for ip in source_ips),
        "authentication_attempts": {
            "successful": sum(ip.get("successful_logons", 0) for ip in source_ips),
            "failed": sum(ip.get("failed_logons", 0) for ip in source_ips)
        }
    }
    
    # Résumé des ports
    port_summary = {}
    for bucket in result.get("aggregations", {}).get("destination_ports", {}).get("buckets", []):
        port = bucket["key"]
        service = sensitive_ports.get(port, "Unknown")
        port_summary[f"{port} ({service})"] = bucket["doc_count"]
    
    # Trier les IPs par nombre de connexions
    source_ips.sort(key=lambda x: x["connection_count"], reverse=True)
    
    return {
        "success": True,
        "hostname": hostname,
        "time_range": time_range,
        "exclude_internal": exclude_internal,
        "total_unique_ips": len(source_ips),
        "source_ips": source_ips,
        "suspicious_ips": suspicious_ips,
        "suspicious_count": len(suspicious_ips),
        "connection_summary": connection_summary,
        "port_summary": dict(sorted(port_summary.items(), key=lambda x: x[1], reverse=True)[:10]),
        "summary": f"Found {len(source_ips)} unique {'external ' if exclude_internal else ''}IPs connecting to {hostname}, {len(suspicious_ips)} suspicious"
    }

# FONCTION 7 CORRIGÉE: get_available_logs
def get_available_logs(time_range: str = "24h") -> Dict[str, Any]:
    """
    Liste tous les types de logs disponibles dans OpenSearch avec leurs statistiques.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7),
        '30d': timedelta(days=30)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(hours=24))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # D'abord, récupérer la liste des indices
    try:
        # Obtenir les stats des indices
        indices_stats = client.client.cat.indices(format="json")
        
        indices_list = []
        total_docs = 0
        
        for index in indices_stats:
            if not index['index'].startswith('.'):  # Exclure les indices système
                indices_list.append({
                    "name": index['index'],
                    "health": index['health'],
                    "status": index['status'],
                    "docs_count": int(index.get('docs.count', 0)),
                    "size": index.get('store.size', '0b')
                })
                total_docs += int(index.get('docs.count', 0))
    except Exception as e:
        logger.error(f"Erreur lors de la récupération des indices: {e}")
        indices_list = []
    
    # Requête pour analyser les logs disponibles
    query = {
        "query": {
            "range": {
                "@timestamp": {
                    "gte": start_time,
                    "lte": "now"
                }
            }
        },
        "aggs": {
            # Sources de logs (par provider/module)
            "log_sources": {
                "terms": {
                    "field": get_keyword_field("event.provider"),  # CORRIGÉ
                    "size": 50,
                    "missing": "Unknown"
                },
                "aggs": {
                    "event_count": {
                        "cardinality": {
                            "field": get_keyword_field("event.code")  # CORRIGÉ
                        }
                    },
                    "sample_events": {
                        "terms": {
                            "field": get_keyword_field("event.code"),  # CORRIGÉ
                            "size": 5
                        }
                    }
                }
            },
            # Modules/agents
            "agent_types": {
                "terms": {
                    "field": "agent.type.keyword",  # Ce champ peut ne pas exister, garde tel quel
                    "size": 20,
                    "missing": "Unknown"
                }
            },
            # Types d'événements
            "event_categories": {
                "terms": {
                    "field": get_keyword_field("event.category"),  # CORRIGÉ
                    "size": 30
                }
            },
            # Actions d'événements
            "event_actions": {
                "terms": {
                    "field": get_keyword_field("event.action"),  # CORRIGÉ
                    "size": 50
                }
            },
            # Hôtes
            "hosts": {
                "terms": {
                    "field": get_keyword_field("host.name"),  # CORRIGÉ
                    "size": 100
                },
                "aggs": {
                    "os_type": {
                        "terms": {
                            "field": "host.os.family.keyword",  # Ce champ peut ne pas exister, garde tel quel
                            "size": 5
                        }
                    }
                }
            },
            # Indices utilisés
            "indices": {
                "terms": {
                    "field": "_index",
                    "size": 50
                }
            },
            # Event codes Windows les plus fréquents
            "windows_events": {
                "filter": {
                    "exists": {
                        "field": "winlog.event_id"
                    }
                },
                "aggs": {
                    "top_events": {
                        "terms": {
                            "field": "winlog.event_id",  # Ce champ est numérique, pas besoin de .keyword
                            "size": 20
                        }
                    }
                }
            },
            # Sysmon events
            "sysmon_events": {
                "filter": {
                    "term": {
                        "winlog.provider_name.keyword": "Microsoft-Windows-Sysmon"
                    }
                },
                "aggs": {
                    "event_types": {
                        "terms": {
                            "field": get_keyword_field("event.code"),  # CORRIGÉ
                            "size": 30
                        }
                    }
                }
            }
        },
        "size": 0
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "time_range": time_range
        }
    
    # Parser les résultats
    aggregations = result.get("aggregations", {})
    
    # Sources de logs avec détails
    log_sources = {}
    for source_bucket in aggregations.get("log_sources", {}).get("buckets", []):
        source_name = source_bucket["key"]
        event_types = [e["key"] for e in source_bucket["sample_events"]["buckets"]]
        
        log_sources[source_name] = {
            "doc_count": source_bucket["doc_count"],
            "unique_event_types": int(source_bucket["event_count"]["value"]),
            "sample_event_codes": event_types
        }
    
    # Types d'agents
    agent_types = {}
    for agent_bucket in aggregations.get("agent_types", {}).get("buckets", []):
        agent_types[agent_bucket["key"]] = agent_bucket["doc_count"]
    
    # Catégories d'événements
    event_categories = {}
    for cat_bucket in aggregations.get("event_categories", {}).get("buckets", []):
        event_categories[cat_bucket["key"]] = cat_bucket["doc_count"]
    
    # Actions d'événements
    event_actions = []
    for action_bucket in aggregations.get("event_actions", {}).get("buckets", [])[:20]:
        event_actions.append({
            "action": action_bucket["key"],
            "count": action_bucket["doc_count"]
        })
    
    # Hôtes et leurs OS
    hosts_info = {}
    windows_hosts = []
    linux_hosts = []
    
    for host_bucket in aggregations.get("hosts", {}).get("buckets", []):
        hostname = host_bucket["key"]
        os_info = []
        
        for os_bucket in host_bucket["os_type"]["buckets"]:
            os_family = os_bucket["key"]
            os_info.append(os_family)
            
            if "windows" in os_family.lower():
                windows_hosts.append(hostname)
            elif "linux" in os_family.lower() or "debian" in os_family.lower():
                linux_hosts.append(hostname)
        
        hosts_info[hostname] = {
            "event_count": host_bucket["doc_count"],
            "os_types": os_info
        }
    
    # Event IDs Windows
    windows_event_ids = {}
    windows_event_mapping = {
        "4624": "Successful Logon",
        "4625": "Failed Logon",
        "4688": "Process Creation",
        "4689": "Process Termination",
        "4634": "Logoff",
        "4672": "Special Privileges Assigned",
        "4720": "User Account Created",
        "4726": "User Account Deleted",
        "4738": "User Account Changed",
        "4732": "Member Added to Security Group",
        "5140": "Network Share Accessed",
        "5142": "Network Share Added",
        "5156": "Windows Firewall Connection",
        "7040": "Service Status Changed",
        "7045": "New Service Installed"
    }
    
    for event_bucket in aggregations.get("windows_events", {}).get("top_events", {}).get("buckets", []):
        event_id = str(event_bucket["key"])  # Convertir en string car event_id peut être numérique
        description = windows_event_mapping.get(event_id, f"Event {event_id}")
        windows_event_ids[f"{event_id} ({description})"] = event_bucket["doc_count"]
    
    # Sysmon events
    sysmon_events = {}
    sysmon_mapping = {
        "1": "Process Creation",
        "2": "File Creation Time Changed",
        "3": "Network Connection",
        "5": "Process Terminated",
        "7": "Image/DLL Loaded",
        "8": "CreateRemoteThread",
        "10": "ProcessAccess",
        "11": "FileCreate",
        "12": "Registry Event (Create/Delete)",
        "13": "Registry Event (Value Set)",
        "15": "FileCreateStreamHash",
        "17": "Pipe Created",
        "18": "Pipe Connected",
        "22": "DNS Query"
    }
    
    for event_bucket in aggregations.get("sysmon_events", {}).get("event_types", {}).get("buckets", []):
        event_code = event_bucket["key"]
        description = sysmon_mapping.get(event_code, f"Sysmon Event {event_code}")
        sysmon_events[f"{event_code} ({description})"] = event_bucket["doc_count"]
    
    # Indices utilisés
    indices_used = {}
    for idx_bucket in aggregations.get("indices", {}).get("buckets", []):
        indices_used[idx_bucket["key"]] = idx_bucket["doc_count"]
    
    # Générer des recommandations basées sur les logs disponibles
    recommendations = []
    
    # Vérifier la couverture Sysmon
    if sysmon_events:
        recommendations.append({
            "type": "positive",
            "message": "Sysmon is deployed - excellent visibility for process and network monitoring"
        })
    else:
        recommendations.append({
            "type": "improvement",
            "message": "Consider deploying Sysmon for enhanced process and network visibility"
        })
    
    # Vérifier les logs d'authentification
    if any("4624" in k for k in windows_event_ids.keys()):
        recommendations.append({
            "type": "positive",
            "message": "Windows authentication logging is active"
        })
    
    # Vérifier la diversité des sources
    if len(log_sources) < 3:
        recommendations.append({
            "type": "improvement",
            "message": "Limited log sources detected. Consider enabling more Windows event channels"
        })
    
    return {
        "success": True,
        "time_range": time_range,
        "total_indices": len(indices_list),
        "indices": indices_list[:20],  # Top 20 indices
        "log_sources": dict(sorted(log_sources.items(), key=lambda x: x[1]["doc_count"], reverse=True)[:20]),
        "agent_types": agent_types,
        "event_categories": dict(sorted(event_categories.items(), key=lambda x: x[1], reverse=True)),
        "event_actions": event_actions,
        "hosts": {
            "total": len(hosts_info),
            "windows": len(windows_hosts),
            "linux": len(linux_hosts),
            "top_hosts": dict(sorted(
                [(k, v["event_count"]) for k, v in hosts_info.items()], 
                key=lambda x: x[1], 
                reverse=True
            )[:10])
        },
        "windows_event_ids": windows_event_ids,
        "sysmon_events": sysmon_events,
        "recommendations": recommendations,
        "summary": f"Found {len(indices_list)} indices with logs from {len(log_sources)} sources"
    }

# FONCTION 8 CORRIGÉE: get_hosts_reached_dst_ip
def get_hosts_reached_dst_ip(destination_ip: str, time_range: str = "7d", include_internal: bool = False) -> Dict[str, Any]:
    """
    VERSION CORRIGÉE - Identifie toutes les machines qui ont contacté une IP de destination spécifique.
    
    Cette fonction est essentielle pour le threat hunting. Elle permet de découvrir
    toutes les machines potentiellement compromises qui communiquent avec un serveur C2,
    une IP malveillante, ou tout autre IOC réseau.
    """
    client = get_client()
    
    # Convertir le time_range en timestamp
    now = datetime.utcnow()
    time_mapping = {
        '1h': timedelta(hours=1),
        '6h': timedelta(hours=6),
        '12h': timedelta(hours=12),
        '24h': timedelta(hours=24),
        '2d': timedelta(days=2),
        '7d': timedelta(days=7),
        '30d': timedelta(days=30)
    }
    
    time_delta = time_mapping.get(time_range, timedelta(days=7))
    start_time = (now - time_delta).isoformat() + "Z"
    
    # Vérifier si l'IP est interne (RFC1918)
    is_internal_ip = (
        destination_ip.startswith("10.") or
        destination_ip.startswith("192.168.") or
        any(destination_ip.startswith(f"172.{i}.") for i in range(16, 32)) or
        destination_ip in ["127.0.0.1", "::1"]
    )
    
    # Si l'IP est interne et include_internal=False, avertir l'utilisateur
    if is_internal_ip and not include_internal:
        logger.warning(f"Destination IP {destination_ip} appears to be internal. Use include_internal=True if intended.")
    
    # Construire la requête de base
    must_conditions = [
        {
            "range": {
                "@timestamp": {
                    "gte": start_time,
                    "lte": "now"
                }
            }
        },
        {
            "term": {
                get_keyword_field("destination.ip"): destination_ip  # CORRIGÉ
            }
        },
        {
            "exists": {
                "field": get_keyword_field("host.name")  # CORRIGÉ
            }
        }
    ]
    
    # Sources d'événements réseau à rechercher
    must_conditions.append({
        "bool": {
            "should": [
                # Sysmon Event ID 3 (Network Connection)
                {"term": {get_keyword_field("event.code"): "3"}},  # CORRIGÉ
                # Windows Event ID 5156 (Firewall connection allowed)
                {"term": {get_keyword_field("event.code"): "5156"}},  # CORRIGÉ
                # Windows Event ID 5157 (Firewall connection blocked)
                {"term": {get_keyword_field("event.code"): "5157"}},  # CORRIGÉ
                # Logs de proxy/firewall génériques
                {"match": {get_keyword_field("event.category"): "network"}},  # CORRIGÉ
                {"match": {get_keyword_field("event.action"): "connection"}},  # CORRIGÉ
                {"exists": {"field": get_keyword_field("network.direction")}},  # CORRIGÉ
                # Logs Zeek/Suricata
                {"match": {"event.dataset": "zeek.conn"}},
                {"match": {"event.dataset": "suricata.eve"}}
            ]
        }
    })
    
    # Si include_internal=False et IP interne, ne pas chercher
    if is_internal_ip and not include_internal:
        return {
            "success": False,
            "error": f"Destination IP {destination_ip} is internal. Use include_internal=True if you want to search for internal communications.",
            "destination_ip": destination_ip,
            "time_range": time_range
        }
    
    query = {
        "query": {
            "bool": {
                "must": must_conditions
            }
        },
        "aggs": {
            # Hôtes ayant contacté l'IP
            "affected_hosts": {
                "terms": {
                    "field": get_keyword_field("host.name"),  # CORRIGÉ
                    "size": 500  # Peut être beaucoup de machines infectées
                },
                "aggs": {
                    "connection_count": {
                        "value_count": {
                            "field": "@timestamp"
                        }
                    },
                    "destination_ports": {
                        "terms": {
                            "field": "destination.port",  # Numérique, pas besoin de .keyword
                            "size": 20
                        }
                    },
                    "source_ports": {
                        "terms": {
                            "field": "source.port",  # Numérique, pas besoin de .keyword
                            "size": 10
                        }
                    },
                    "protocols": {
                        "terms": {
                            "field": get_keyword_field("network.protocol"),  # CORRIGÉ
                            "size": 10
                        }
                    },
                    "users": {
                        "terms": {
                            "field": get_keyword_field("user.name"),  # CORRIGÉ
                            "size": 10
                        }
                    },
                    "processes": {
                        "terms": {
                            "field": get_keyword_field("process.name"),  # CORRIGÉ
                            "size": 15
                        }
                    },
                    "first_connection": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "last_connection": {
                        "max": {
                            "field": "@timestamp"
                        }
                    },
                    "data_sent": {
                        "sum": {
                            "field": "network.bytes"  # Numérique, pas besoin de .keyword
                        }
                    },
                    "connection_states": {
                        "terms": {
                            "field": get_keyword_field("network.connection.state"),  # CORRIGÉ
                            "size": 10
                        }
                    }
                }
            },
            # Timeline des connexions (par heure)
            "connection_timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 1
                },
                "aggs": {
                    "unique_hosts": {
                        "cardinality": {
                            "field": get_keyword_field("host.name")  # CORRIGÉ
                        }
                    }
                }
            },
            # Ports de destination les plus utilisés
            "destination_ports": {
                "terms": {
                    "field": "destination.port",  # Numérique, pas besoin de .keyword
                    "size": 20
                }
            },
            # Protocoles utilisés
            "protocols": {
                "terms": {
                    "field": get_keyword_field("network.protocol"),  # CORRIGÉ
                    "size": 10
                }
            },
            # Processus à l'origine des connexions
            "source_processes": {
                "terms": {
                    "field": get_keyword_field("process.name"),  # CORRIGÉ
                    "size": 20,
                    "min_doc_count": 2  # Processus vus au moins 2 fois
                }
            },
            # Utilisateurs impliqués
            "users_involved": {
                "terms": {
                    "field": get_keyword_field("user.name"),  # CORRIGÉ
                    "size": 50
                }
            },
            # États de connexion
            "connection_states": {
                "terms": {
                    "field": get_keyword_field("network.connection.state"),  # CORRIGÉ
                    "size": 10
                }
            }
        },
        "size": 100,  # Récupérer les 100 dernières connexions pour analyse détaillée
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "host.name",
            "source.ip",
            "source.port", 
            "destination.port",
            "network.protocol",
            "network.bytes",
            "network.packets",
            "process.name",
            "process.pid",
            "user.name",
            "network.connection.state",
            "event.action"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query, index="soc-test-data,winlogbeat-*")
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "destination_ip": destination_ip,
            "time_range": time_range
        }
    
    # Parser les résultats détaillés
    aggregations = result.get("aggregations", {})
    affected_hosts = []
    
    # Ports suspects (souvent utilisés par les malwares)
    suspicious_ports = {
        443: "HTTPS (possible C2 over HTTPS)",
        80: "HTTP (possible C2 over HTTP)", 
        53: "DNS (possible DNS tunneling)",
        8080: "HTTP-Alt (common C2 port)",
        8443: "HTTPS-Alt (common C2 port)",
        9999: "Common backdoor port",
        1337: "Elite/Hacker port",
        4444: "Common reverse shell port",
        4445: "Common reverse shell port",
        6666: "Common backdoor port",
        31337: "Back Orifice default port",
        12345: "NetBus default port"
    }
    
    # Processus suspects qui ne devraient pas faire de connexions réseau
    suspicious_processes = [
        "notepad.exe", "calc.exe", "mspaint.exe", "wordpad.exe",
        "svchost.exe", "lsass.exe", "winlogon.exe", "csrss.exe",
        "powershell.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe"
    ]
    
    # Analyser chaque hôte affecté
    for host_bucket in aggregations.get("affected_hosts", {}).get("buckets", []):
        hostname = host_bucket["key"]
        
        # Analyser les ports utilisés
        dest_ports = []
        suspicious_port_usage = []
        for port_bucket in host_bucket["destination_ports"]["buckets"]:
            port = port_bucket["key"]
            count = port_bucket["doc_count"]
            dest_ports.append({"port": port, "count": count})
            
            if port in suspicious_ports:
                suspicious_port_usage.append({
                    "port": port,
                    "description": suspicious_ports[port],
                    "count": count
                })
        
        # Analyser les processus
        processes = []
        suspicious_process_activity = []
        for proc_bucket in host_bucket["processes"]["buckets"]:
            process_name = proc_bucket["key"]
            count = proc_bucket["doc_count"]
            processes.append({"process": process_name, "count": count})
            
            if process_name.lower() in [p.lower() for p in suspicious_processes]:
                suspicious_process_activity.append({
                    "process": process_name,
                    "count": count,
                    "reason": "Process not expected to make network connections"
                })
        
        # Analyser les utilisateurs
        users = [u["key"] for u in host_bucket["users"]["buckets"] if u["key"]]
        
        # Calculer la durée de communication
        first_conn = host_bucket["first_connection"]["value_as_string"]
        last_conn = host_bucket["last_connection"]["value_as_string"]
        
        first_dt = datetime.fromisoformat(first_conn.replace("Z", "+00:00"))
        last_dt = datetime.fromisoformat(last_conn.replace("Z", "+00:00"))
        duration_hours = (last_dt - first_dt).total_seconds() / 3600
        
        # Volume de données transféré
        bytes_sent = host_bucket["data_sent"]["value"] or 0
        
        # États de connexion
        conn_states = {}
        for state_bucket in host_bucket["connection_states"]["buckets"]:
            conn_states[state_bucket["key"]] = state_bucket["doc_count"]
        
        # Évaluer le niveau de suspicion pour cet hôte
        suspicion_score = 0
        suspicion_reasons = []
        
        # 1. Volume de connexions
        connection_count = int(host_bucket["connection_count"]["value"])
        if connection_count > 100:
            suspicion_score += 3
            suspicion_reasons.append(f"High connection volume: {connection_count}")
        elif connection_count > 20:
            suspicion_score += 1
            suspicion_reasons.append(f"Moderate connection volume: {connection_count}")
        
        # 2. Durée de communication
        if duration_hours > 24:
            suspicion_score += 2
            suspicion_reasons.append(f"Long communication period: {duration_hours:.1f} hours")
        
        # 3. Ports suspects
        if suspicious_port_usage:
            suspicion_score += len(suspicious_port_usage)
            suspicion_reasons.append(f"Suspicious ports: {[p['port'] for p in suspicious_port_usage]}")
        
        # 4. Processus suspects
        if suspicious_process_activity:
            suspicion_score += len(suspicious_process_activity) * 2
            suspicion_reasons.append(f"Suspicious processes: {[p['process'] for p in suspicious_process_activity]}")
        
        # 5. Volume de données (possible exfiltration)
        if bytes_sent > 100 * 1024 * 1024:  # > 100MB
            suspicion_score += 3
            suspicion_reasons.append(f"Large data transfer: {bytes_sent / (1024*1024):.1f} MB")
        elif bytes_sent > 10 * 1024 * 1024:  # > 10MB
            suspicion_score += 1
            suspicion_reasons.append(f"Moderate data transfer: {bytes_sent / (1024*1024):.1f} MB")
        
        # 6. Communication constante (possible beacon)
        if connection_count > 50 and duration_hours > 1:
            avg_connections_per_hour = connection_count / duration_hours
            if avg_connections_per_hour > 10:
                suspicion_score += 2
                suspicion_reasons.append(f"Possible beaconing: {avg_connections_per_hour:.1f} conn/hour")
        
        host_info = {
            "hostname": hostname,
            "connection_count": connection_count,
            "destination_ports": dest_ports,
            "suspicious_ports": suspicious_port_usage,
            "processes": processes,
            "suspicious_processes": suspicious_process_activity,
            "users": users,
            "protocols": [p["key"] for p in host_bucket["protocols"]["buckets"]],
            "first_connection": first_conn,
            "last_connection": last_conn,
            "duration_hours": round(duration_hours, 2),
            "bytes_transferred": bytes_sent,
            "connection_states": conn_states,
            "suspicion_score": suspicion_score,
            "suspicion_reasons": suspicion_reasons,
            "risk_level": "HIGH" if suspicion_score >= 5 else "MEDIUM" if suspicion_score >= 2 else "LOW"
        }
        
        affected_hosts.append(host_info)
    
    # Analyser la timeline des connexions
    connection_timeline = []
    for bucket in aggregations.get("connection_timeline", {}).get("buckets", []):
        hour = bucket["key_as_string"]
        connections = bucket["doc_count"]
        unique_hosts = int(bucket["unique_hosts"]["value"])
        
        connection_timeline.append({
            "timestamp": hour,
            "total_connections": connections,
            "unique_hosts": unique_hosts
        })
    
    # Analyser les patterns de communication
    communication_patterns = {
        "total_connections": sum(host["connection_count"] for host in affected_hosts),
        "peak_connections_per_hour": max([t["total_connections"] for t in connection_timeline], default=0),
        "communication_spread_hours": len(connection_timeline),
        "beaconing_indicators": []
    }
    
    # Détecter le beaconing (communication régulière avec un C2)
    if len(connection_timeline) > 4:  # Au moins 4 heures de données
        hourly_connections = [t["total_connections"] for t in connection_timeline]
        avg_hourly = sum(hourly_connections) / len(hourly_connections)
        
        # Si la moyenne est > 5 connexions/heure et relativement régulière
        if avg_hourly > 5:
            # Calculer la variance pour détecter la régularité
            variance = sum((x - avg_hourly) ** 2 for x in hourly_connections) / len(hourly_connections)
            coefficient_variation = (variance ** 0.5) / avg_hourly if avg_hourly > 0 else 0
            
            if coefficient_variation < 0.5:  # Communication relativement régulière
                communication_patterns["beaconing_indicators"].append({
                    "type": "Regular communication pattern",
                    "average_connections_per_hour": round(avg_hourly, 2),
                    "regularity_coefficient": round(coefficient_variation, 3),
                    "description": "Potential C2 beaconing detected"
                })
    
    # Résumé des ports utilisés
    ports_used = {}
    for bucket in aggregations.get("destination_ports", {}).get("buckets", []):
        port = bucket["key"]
        count = bucket["doc_count"]
        service = suspicious_ports.get(port, "Unknown service")
        ports_used[f"{port} ({service})"] = count
    
    # Résumé des utilisateurs
    user_activity = {}
    for bucket in aggregations.get("users_involved", {}).get("buckets", []):
        user = bucket["key"]
        count = bucket["doc_count"]
        user_activity[user] = count
    
    # Évaluation globale de la sévérité
    high_risk_hosts = [h for h in affected_hosts if h["risk_level"] == "HIGH"]
    total_hosts = len(affected_hosts)
    
    if len(high_risk_hosts) > 0:
        severity_assessment = "CRITICAL"
        severity_reason = f"{len(high_risk_hosts)} hosts with high-risk indicators"
    elif total_hosts > 10:
        severity_assessment = "HIGH" 
        severity_reason = f"Large number of affected hosts: {total_hosts}"
    elif total_hosts > 3:
        severity_assessment = "MEDIUM"
        severity_reason = f"Multiple hosts affected: {total_hosts}"
    else:
        severity_assessment = "LOW"
        severity_reason = f"Limited number of affected hosts: {total_hosts}"
    
    # Indicateurs de menace
    threat_indicators = []
    
    # 1. Beaconing
    if communication_patterns["beaconing_indicators"]:
        threat_indicators.append({
            "type": "C2 Beaconing",
            "severity": "HIGH",
            "description": "Regular communication pattern suggests C2 server"
        })
    
    # 2. Processus suspects
    all_suspicious_processes = set()
    for host in affected_hosts:
        for proc in host["suspicious_processes"]:
            all_suspicious_processes.add(proc["process"])
    
    if all_suspicious_processes:
        threat_indicators.append({
            "type": "Suspicious Process Network Activity",
            "severity": "HIGH", 
            "description": f"Processes not expected to communicate: {', '.join(all_suspicious_processes)}"
        })
    
    # 3. Volume de données élevé
    total_bytes = sum(host["bytes_transferred"] for host in affected_hosts)
    if total_bytes > 500 * 1024 * 1024:  # > 500MB
        threat_indicators.append({
            "type": "Potential Data Exfiltration",
            "severity": "HIGH",
            "description": f"Large data transfer detected: {total_bytes / (1024*1024*1024):.2f} GB"
        })
    
    # 4. Propagation rapide
    if total_hosts > 5 and len(connection_timeline) < 6:  # Beaucoup d'hôtes en peu de temps
        threat_indicators.append({
            "type": "Rapid Lateral Movement",
            "severity": "CRITICAL",
            "description": f"{total_hosts} hosts contacted destination in {len(connection_timeline)} hours"
        })
    
    # Trier les hôtes par score de suspicion
    affected_hosts.sort(key=lambda x: x["suspicion_score"], reverse=True)
    
    return {
        "success": True,
        "destination_ip": destination_ip,
        "is_internal_ip": is_internal_ip,
        "time_range": time_range,
        "total_hosts": total_hosts,
        "affected_hosts": affected_hosts,
        "communication_patterns": communication_patterns,
        "connection_timeline": connection_timeline,
        "threat_indicators": threat_indicators,
        "ports_used": dict(sorted(ports_used.items(), key=lambda x: x[1], reverse=True)),
        "user_activity": dict(sorted(user_activity.items(), key=lambda x: x[1], reverse=True)),
        "severity_assessment": {
            "level": severity_assessment,
            "reason": severity_reason,
            "high_risk_hosts": len(high_risk_hosts)
        },
        "protocols_used": [bucket["key"] for bucket in aggregations.get("protocols", {}).get("buckets", [])],
        "summary": f"Found {total_hosts} hosts communicating with {destination_ip}. Severity: {severity_assessment} - {severity_reason}"
    }

# FONCTION DE ROUTING CORRIGÉE
def opensearch_query(query_type: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Fonction de routing qui dirige vers les bonnes fonctions OpenSearch avec champs corrigés.
    
    Cette fonction sert d'interface unifiée pour toutes les requêtes OpenSearch du SOC.
    Elle route automatiquement vers la fonction appropriée selon le type de requête.
    
    Args:
        query_type (str): Type de requête ("ioc", "destination_ip", "process", "user", "host", etc.)
        params (Dict): Paramètres de la requête
        
    Returns:
        Dict contenant les résultats de la requête
        
    Examples:
        # Chercher qui a contacté une IP suspecte
        result = opensearch_query("destination_ip", {"destination_ip": "185.159.158.1", "time_range": "7d"})
        
        # Analyser un utilisateur
        result = opensearch_query("user", {"username": "jmichel", "time_range": "24h"})
        
        # Analyser un hôte complet
        result = opensearch_query("host", {"hostname": "host_8291", "time_range": "24h"})
    """
    try:
        if query_type == "ioc":
            # Recherche d'IOC général
            ioc = params.get('ioc')
            time_range = params.get('time_range', '24h')
            
            # Détecter si c'est une IP
            import re
            ip_pattern = ip_pattern = r'^((25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(25[0-5]|2[0-4]\d|[01]?\d?\d)$'
            if re.match(ip_pattern, ioc):
                # Si c'est une IP, chercher qui l'a contactée
                return get_hosts_reached_dst_ip(ioc, time_range)
            else:
                # Sinon, recherche générale
                return {"success": False, "error": "IOC type not supported yet"}
        
        elif query_type == "destination_ip":
            # Nouvelle fonction pour IP spécifique
            destination_ip = params.get('destination_ip') or params.get('ip')
            time_range = params.get('time_range', '7d')
            include_internal = params.get('include_internal', False)
            return get_hosts_reached_dst_ip(destination_ip, time_range, include_internal)
        
        elif query_type == "process":
            process_name = params.get('process_name')
            hostname = params.get('hostname')
            username = params.get('username')
            time_range = params.get('time_range', '24h')
            
            if hostname and username:
                return win_get_process_cmdlines_host_user(hostname, username, time_range)
            elif hostname:
                return win_get_process_cmdlines_host(hostname, time_range, process_name)
            elif username:
                return win_get_process_cmdlines_user(username, time_range)
            else:
                return {"success": False, "error": "Need hostname or username for process search"}
        
        elif query_type == "network":
            ip = params.get('ip')
            hostname = params.get('hostname')
            time_range = params.get('time_range', '24h')
            direction = params.get('direction', 'both')
            
            if direction == "destination" and ip:
                # Rechercher qui a contacté cette IP
                return get_hosts_reached_dst_ip(ip, time_range)
            elif direction == "source" and hostname:
                # Rechercher quelles IPs ont contacté cet hôte
                return win_get_source_ip_host(hostname, time_range)
            else:
                return {"success": False, "error": "Specify IP for destination or hostname for source"}
        
        elif query_type == "user":
            username = params.get('username')
            hostname = params.get('hostname')
            time_range = params.get('time_range', '7d')
            event_type = params.get('event_type', 'all')
            
            if event_type == "authentication":
                if hostname:
                    return win_get_logged_users_on_host(hostname, time_range)
                else:
                    return win_get_user_logged_on_hosts(username, time_range)
            elif event_type == "process":
                return win_get_process_cmdlines_user(username, time_range)
            else:
                # Vue globale utilisateur
                return win_get_user_logged_on_hosts(username, time_range)
        
        elif query_type == "host":
            hostname = params.get('hostname')
            time_range = params.get('time_range', '24h')
            
            # Retourner un résumé complet de l'hôte
            result = {
                "success": True,
                "hostname": hostname,
                "users": win_get_logged_users_on_host(hostname, time_range),
                "processes": win_get_process_cmdlines_host(hostname, time_range),
                "source_ips": win_get_source_ip_host(hostname, time_range)
            }
            return result
        
        elif query_type == "discovery":
            time_range = params.get('time_range', '24h')
            return get_available_logs(time_range)
        
        elif query_type == "custom":
            # Pour les requêtes personnalisées
            return {"success": False, "error": "Custom queries not implemented yet"}
        
        else:
            return {
                "success": False,
                "error": f"Unknown query type: {query_type}. Available: ioc, destination_ip, process, network, user, host, discovery, custom"
            }
    
    except Exception as e:
        return {
            "success": False,
            "error": f"OpenSearch query error: {str(e)}",
            "query_type": query_type,
            "params": params
        }

# FONCTIONS DE TEST ET VALIDATION

def test_all_corrected_functions() -> Dict[str, Any]:
    """
    Teste toutes les fonctions corrigées avec des données de test.
    
    Cette fonction vérifie que toutes les corrections de champs .keyword
    fonctionnent correctement et que les requêtes n'échouent plus.
    
    Returns:
        Dict avec les résultats des tests
    """
    test_results = {
        "total_tests": 0,
        "passed_tests": 0,
        "failed_tests": 0,
        "test_details": []
    }
    
    # Test 1: win_get_logged_users_on_host
    test_results["total_tests"] += 1
    try:
        result = win_get_logged_users_on_host("host_8291", "1h")
        if result.get("success", False):
            test_results["passed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_logged_users_on_host",
                "status": "PASSED",
                "message": f"Found {result.get('total_unique_users', 0)} users"
            })
        else:
            test_results["failed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_logged_users_on_host",
                "status": "FAILED",
                "error": result.get("error", "Unknown error")
            })
    except Exception as e:
        test_results["failed_tests"] += 1
        test_results["test_details"].append({
            "function": "win_get_logged_users_on_host",
            "status": "FAILED",
            "error": str(e)
        })
    
    # Test 2: win_get_user_logged_on_hosts
    test_results["total_tests"] += 1
    try:
        result = win_get_user_logged_on_hosts("jmichel", "1h")
        if result.get("success", False):
            test_results["passed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_user_logged_on_hosts",
                "status": "PASSED",
                "message": f"Found {result.get('total_hosts', 0)} hosts"
            })
        else:
            test_results["failed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_user_logged_on_hosts",
                "status": "FAILED",
                "error": result.get("error", "Unknown error")
            })
    except Exception as e:
        test_results["failed_tests"] += 1
        test_results["test_details"].append({
            "function": "win_get_user_logged_on_hosts",
            "status": "FAILED",
            "error": str(e)
        })
    
    # Test 3: win_get_process_cmdlines_user
    test_results["total_tests"] += 1
    try:
        result = win_get_process_cmdlines_user("jmichel", "1h")
        if result.get("success", False):
            test_results["passed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_process_cmdlines_user",
                "status": "PASSED",
                "message": f"Found {result.get('total_processes', 0)} processes"
            })
        else:
            test_results["failed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_process_cmdlines_user",
                "status": "FAILED",
                "error": result.get("error", "Unknown error")
            })
    except Exception as e:
        test_results["failed_tests"] += 1
        test_results["test_details"].append({
            "function": "win_get_process_cmdlines_user",
            "status": "FAILED",
            "error": str(e)
        })
    
    # Test 4: win_get_source_ip_host
    test_results["total_tests"] += 1
    try:
        result = win_get_source_ip_host("host_8291", "1h")
        if result.get("success", False):
            test_results["passed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_source_ip_host",
                "status": "PASSED",
                "message": f"Found {result.get('total_unique_ips', 0)} source IPs"
            })
        else:
            test_results["failed_tests"] += 1
            test_results["test_details"].append({
                "function": "win_get_source_ip_host",
                "status": "FAILED",
                "error": result.get("error", "Unknown error")
            })
    except Exception as e:
        test_results["failed_tests"] += 1
        test_results["test_details"].append({
            "function": "win_get_source_ip_host",
            "status": "FAILED",
            "error": str(e)
        })
    
    # Test 5: get_hosts_reached_dst_ip
    test_results["total_tests"] += 1
    try:
        result = get_hosts_reached_dst_ip("8.8.8.8", "1h", include_internal=True)
        if result.get("success", False):
            test_results["passed_tests"] += 1
            test_results["test_details"].append({
                "function": "get_hosts_reached_dst_ip",
                "status": "PASSED",
                "message": f"Found {result.get('total_hosts', 0)} hosts contacting destination"
            })
        else:
            test_results["failed_tests"] += 1
            test_results["test_details"].append({
                "function": "get_hosts_reached_dst_ip",
                "status": "FAILED",
                "error": result.get("error", "Unknown error")
            })
    except Exception as e:
        test_results["failed_tests"] += 1
        test_results["test_details"].append({
            "function": "get_hosts_reached_dst_ip",
            "status": "FAILED",
            "error": str(e)
        })
    
    # Calculer le pourcentage de réussite
    if test_results["total_tests"] > 0:
        success_rate = (test_results["passed_tests"] / test_results["total_tests"]) * 100
        test_results["success_rate"] = round(success_rate, 2)
    else:
        test_results["success_rate"] = 0
    
    # Statut global
    if test_results["failed_tests"] == 0:
        test_results["overall_status"] = "ALL TESTS PASSED ✅"
    elif test_results["passed_tests"] > test_results["failed_tests"]:
        test_results["overall_status"] = "MOSTLY WORKING ⚠️"
    else:
        test_results["overall_status"] = "NEEDS FIXING ❌"
    
    return test_results

# Instance globale du client (reste identique)
_client = None

def get_client() -> WindowsOpenSearchClient:
    """Récupère ou crée une instance du client"""
    global _client
    if _client is None:
        _client = WindowsOpenSearchClient()
    return _client

# FONCTION PRINCIPALE POUR TESTER TOUT
if __name__ == "__main__":
    print("=== Test de connexion OpenSearch ===")
    
    # Test de base
    connection_test = test_opensearch_connection()
    print(json.dumps(connection_test, indent=2))
    
    if connection_test["success"]:
        print("\n=== Test de toutes les fonctions corrigées ===")
        
        # Test complet de toutes les fonctions
        full_test = test_all_corrected_functions()
        print(json.dumps(full_test, indent=2))
        
        print(f"\n🎯 RÉSUMÉ DES TESTS:")
        print(f"   Status global: {full_test['overall_status']}")
        print(f"   Tests réussis: {full_test['passed_tests']}/{full_test['total_tests']}")
        print(f"   Taux de réussite: {full_test['success_rate']}%")
        
        # Afficher les détails des échecs
        failed_tests = [t for t in full_test['test_details'] if t['status'] == 'FAILED']
        if failed_tests:
            print(f"\n❌ TESTS ÉCHOUÉS:")
            for test in failed_tests:
                print(f"   - {test['function']}: {test['error']}")
        else:
            print(f"\n✅ TOUTES LES CORRECTIONS SONT FONCTIONNELLES!")
            print(f"   Plus d'erreurs 'Text fields are not optimised for operations'")
            print(f"   Pool de connexions configuré correctement")
            print(f"   Tous les champs .keyword utilisés")
        
        print(f"\n=== Recommandations ===")
        for rec in connection_test.get("recommendations", []):
            print(f"   ✓ {rec}")
    
    else:
        print("❌ Problème de connexion OpenSearch - Vérifiez que le service est démarré")
        print("   sudo systemctl status opensearch")
        print("   sudo systemctl start opensearch")