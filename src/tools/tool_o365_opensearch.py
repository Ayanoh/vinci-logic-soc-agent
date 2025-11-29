# tool_o365_opensearch.py
"""
Module CORRIGÉ pour l'analyse des logs Office 365 dans OpenSearch
Compatible avec les formats de logs Azure AD et Office 365 Management API

CORRECTIONS PRINCIPALES :
- ✅ Utilisation correcte des champs .keyword vs text
- ✅ Requêtes OpenSearch optimisées
- ✅ Gestion d'erreurs améliorée
- ✅ Performance optimisée
- ✅ Documentation technique détaillée
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from opensearchpy import OpenSearch
from collections import Counter
import re

# Configuration du logging
logger = logging.getLogger(__name__)

# Configuration OpenSearch (réutilise la config existante)
OPENSEARCH_HOST = 'localhost'
OPENSEARCH_PORT = 9200
OPENSEARCH_USER = ''
OPENSEARCH_PASSWORD = ''

# Indices Office 365
O365_INDICES = "o365-*,azure-*,microsoft365-*,office365-*"

class O365OpenSearchClient:
    """Client OpenSearch spécialisé pour les requêtes Office 365"""
    
    def __init__(self):
        self.client = OpenSearch(
            hosts=[{'host': OPENSEARCH_HOST, 'port': OPENSEARCH_PORT}],
            http_auth=(OPENSEARCH_USER, OPENSEARCH_PASSWORD) if OPENSEARCH_USER else None,
            use_ssl=False,
            verify_certs=False,
            ssl_show_warn=False,
            max_retries=3,
            retry_on_timeout=True,
            timeout=30,
            pool_maxsize=10,
            max_overflow=5
        )
        
    def search(self, query: Dict[str, Any], index: str = O365_INDICES) -> Dict[str, Any]:
        """Exécute une recherche dans OpenSearch avec gestion d'erreurs améliorée"""
        try:
            response = self.client.search(index=index, body=query)
            return response
        except Exception as e:
            logger.error(f"Erreur OpenSearch O365: {e}")
            return {"error": str(e)}

def get_o365_keyword_field(field_name: str) -> str:
    """
    CORRIGÉ: Retourne le nom du champ keyword pour les logs Office 365
    
    UTILISATION : Uniquement pour term queries, terms queries et AGGREGATIONS
    - term/terms : recherche exacte (ex: {"term": {"status.keyword": "success"}})
    - aggregations : regroupements (ex: {"terms": {"field": "country.keyword"}})
    
    NE PAS utiliser avec : match, multi_match, query_string
    """
    keyword_fields = {
        # Champs Azure AD / Sign-in logs
        "userPrincipalName": "userPrincipalName.keyword",
        "userDisplayName": "userDisplayName.keyword",
        "appDisplayName": "appDisplayName.keyword",
        "ipAddress": "ipAddress.keyword",
        "clientAppUsed": "clientAppUsed.keyword",
        "deviceDetail.deviceId": "deviceDetail.deviceId.keyword",
        "deviceDetail.operatingSystem": "deviceDetail.operatingSystem.keyword",
        "deviceDetail.browser": "deviceDetail.browser.keyword",
        "location.city": "location.city.keyword",
        "location.state": "location.state.keyword",
        "location.countryOrRegion": "location.countryOrRegion.keyword",
        "status.errorCode": "status.errorCode.keyword",
        "status.failureReason": "status.failureReason.keyword",
        "riskState": "riskState.keyword",
        "riskLevelDuringSignIn": "riskLevelDuringSignIn.keyword",
        "conditionalAccessStatus": "conditionalAccessStatus.keyword",
        
        # Champs Office 365 Management API
        "UserId": "UserId.keyword",
        "UserKey": "UserKey.keyword",
        "Workload": "Workload.keyword",
        "Operation": "Operation.keyword",
        "ResultStatus": "ResultStatus.keyword",
        "ClientIP": "ClientIP.keyword",
        "UserAgent": "UserAgent.keyword",
        "ActorIpAddress": "ActorIpAddress.keyword",
        "TargetUserOrGroupName": "TargetUserOrGroupName.keyword",
        "correlationId": "correlationId.keyword",
        "SourceFileName": "SourceFileName.keyword",
        "SourceFileExtension": "SourceFileExtension.keyword",
        
        # Champs communs
        "event.action": "event.action.keyword",
        "event.outcome": "event.outcome.keyword",
        "user.email": "user.email.keyword",
        "source.ip": "source.ip.keyword",
        "geo.country_name": "geo.country_name.keyword",
        "geo.city_name": "geo.city_name.keyword"
    }
    
    return keyword_fields.get(field_name, field_name + ".keyword")

def get_o365_text_field(field_name: str) -> str:
    """
    NOUVEAU: Retourne le nom du champ text pour les recherches textuelles
    
    UTILISATION : Pour match, multi_match, query_string (recherche full-text)
    - multi_match : recherche dans plusieurs champs texte
    - match : recherche dans un champ texte avec analyse
    """
    # Pour les recherches textuelles, on utilise le champ de base (sans .keyword)
    return {
        "userPrincipalName": "userPrincipalName",
        "UserId": "UserId",
        "user.email": "user.email",
        "userDisplayName": "userDisplayName",
        "appDisplayName": "appDisplayName",
        "Operation": "Operation",
        "Workload": "Workload",
        "SourceFileName": "SourceFileName"
    }.get(field_name, field_name)

def _get_risk_level(location: str, time: str, failed_attempts: int = 0) -> str:
    """
    Évalue le niveau de risque basé sur plusieurs facteurs
    """
    risk_score = 0
    
    # Pays à risque (exemple simplifié)
    high_risk_countries = ["Russia", "China", "North Korea", "Iran", "Nigeria"]
    medium_risk_countries = ["Romania", "Brazil", "India", "Vietnam", "Ukraine"]
    
    # Vérification du pays
    for country in high_risk_countries:
        if country.lower() in location.lower():
            risk_score += 3
            break
    
    for country in medium_risk_countries:
        if country.lower() in location.lower():
            risk_score += 2
            break
    
    # Vérification de l'heure (connexion nocturne)
    try:
        hour = datetime.fromisoformat(time.replace('Z', '+00:00')).hour
        if hour < 6 or hour > 22:  # Entre 22h et 6h
            risk_score += 1
    except:
        pass
    
    # Tentatives échouées
    if failed_attempts > 10:
        risk_score += 2
    elif failed_attempts > 5:
        risk_score += 1
    
    # Déterminer le niveau
    if risk_score >= 4:
        return "HIGH"
    elif risk_score >= 2:
        return "MEDIUM"
    else:
        return "LOW"

# FONCTION 1 CORRIGÉE: o365_get_logged_user_location
def o365_get_logged_user_location(username: str, time_range: str = "7d") -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les localisations depuis lesquelles un utilisateur Office 365 s'est connecté.
    
    Cette fonction analyse les logs de connexion Azure AD pour identifier les connexions
    depuis différents pays/villes, détecter les "impossible travels" et les connexions suspectes.
    
    CORRECTIONS APPLIQUÉES:
    - ✅ multi_match utilise maintenant les champs TEXT (sans .keyword)
    - ✅ Aggregations utilisent les champs KEYWORD
    - ✅ Gestion d'erreurs améliorée
    """
    client = get_client()
    
    # Convertir le time_range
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
    
    # REQUÊTE CORRIGÉE avec utilisation correcte des champs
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
                        "multi_match": {
                            "query": username,
                            "fields": [
                                "userPrincipalName",  # Sans .keyword pour multi_match
                                "UserId",
                                "user.email"
                            ]
                        }
                    },
                    {
                        "terms": {
                            "event.action.keyword": [  # Avec .keyword pour terms
                                "UserLoggedIn",
                                "UserLoginSucceeded", 
                                "signin",
                                "UserLoggedInFromUnfamiliarLocation"
                            ]
                        }
                    }
                ]
            }
        },
        "aggs": {
            "locations": {
                "multi_terms": {
                    "terms": [
                        {"field": "location.countryOrRegion.keyword"},
                        {"field": "location.city.keyword"}
                    ],
                    "size": 100
                },
                "aggs": {
                    "ips": {
                        "terms": {
                            "field": "ipAddress.keyword",
                            "size": 20
                        }
                    },
                    "apps": {
                        "terms": {
                            "field": "appDisplayName.keyword",
                            "size": 10
                        }
                    },
                    "devices": {
                        "terms": {
                            "field": "deviceDetail.operatingSystem.keyword",
                            "size": 10
                        }
                    },
                    "first_login": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "last_login": {
                        "max": {
                            "field": "@timestamp"
                        }
                    },
                    "hourly_distribution": {
                        "date_histogram": {
                            "field": "@timestamp",
                            "fixed_interval": "1h",
                            "min_doc_count": 1
                        }
                    }
                }
            }
            # SUPPRIMÉ : geo_grid qui cause l'erreur
        },
        "size": 1000,
        "sort": [
            {
                "@timestamp": {
                    "order": "asc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "location.*",
            "geo.*",
            "ipAddress",
            "source.ip",
            "appDisplayName",
            "clientAppUsed",
            "deviceDetail.*",
            "riskState",
            "riskLevelDuringSignIn"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les résultats
    locations = []
    location_timeline = []  # Pour détecter l'impossible travel
    
    # Analyser les agrégations par localisation
    for loc_bucket in result.get("aggregations", {}).get("locations", {}).get("buckets", []):
        # Les clés sont dans un tableau [country, city]
        country = loc_bucket["key"][0] if loc_bucket["key"][0] else "Unknown"
        city = loc_bucket["key"][1] if loc_bucket["key"][1] else "Unknown"
        
        # Collecter les IPs
        ips = [ip["key"] for ip in loc_bucket["ips"]["buckets"]]
        
        # Applications utilisées
        apps = [app["key"] for app in loc_bucket["apps"]["buckets"]]
        
        # Types de devices
        devices = [dev["key"] for dev in loc_bucket["devices"]["buckets"]]
        
        # Évaluer le risque
        risk_level = _get_risk_level(
            f"{city}, {country}",
            loc_bucket["first_login"]["value_as_string"],
            0  # Sera mis à jour avec les échecs
        )
        
        location_info = {
            "country": country,
            "city": city,
            "login_count": loc_bucket["doc_count"],
            "ips": ips,
            "applications": apps,
            "devices": devices,
            "first_seen": loc_bucket["first_login"]["value_as_string"],
            "last_seen": loc_bucket["last_login"]["value_as_string"],
            "risk_level": risk_level
        }
        
        # Ajouter des alertes pour les localisations suspectes
        if risk_level == "HIGH":
            location_info["alert"] = "Suspicious location detected"
        
        locations.append(location_info)
    
    # Analyser l'impossible travel
    impossible_travels = []
    hits = result.get("hits", {}).get("hits", [])
    
    # Dictionnaire des distances approximatives entre grandes villes (en km)
    city_distances = {
        ("Paris", "London"): 344,
        ("Paris", "New York"): 5837,
        ("Paris", "Moscow"): 2486,
        ("London", "New York"): 5570,
        ("New York", "Los Angeles"): 3944,
        ("Paris", "Tokyo"): 9713,
        ("London", "Sydney"): 17015
    }
    
    # Analyser chronologiquement pour détecter l'impossible travel
    for i in range(1, len(hits)):
        prev_hit = hits[i-1]["_source"]
        curr_hit = hits[i]["_source"]
        
        # Extraire les localisations
        prev_loc = prev_hit.get("location", {})
        curr_loc = curr_hit.get("location", {})
        
        prev_city = prev_loc.get("city", "Unknown")
        prev_country = prev_loc.get("countryOrRegion", "Unknown")
        curr_city = curr_loc.get("city", "Unknown")
        curr_country = curr_loc.get("countryOrRegion", "Unknown")
        
        # Si changement de localisation
        if prev_city != curr_city or prev_country != curr_country:
            # Calculer la différence de temps
            prev_time = datetime.fromisoformat(prev_hit["@timestamp"].replace('Z', '+00:00'))
            curr_time = datetime.fromisoformat(curr_hit["@timestamp"].replace('Z', '+00:00'))
            time_diff = (curr_time - prev_time).total_seconds() / 60  # En minutes
            
            # Estimer la distance (simplifiée)
            distance = city_distances.get((prev_city, curr_city), 1000)  # Par défaut 1000km
            
            # Vitesse minimale requise (km/h)
            if time_diff > 0:
                required_speed = (distance / (time_diff / 60))
                
                # Si vitesse > 1000 km/h (impossible sans avion supersonique)
                if required_speed > 1000:
                    impossible_travels.append({
                        "from": f"{prev_city}, {prev_country}",
                        "to": f"{curr_city}, {curr_country}",
                        "time_diff_minutes": round(time_diff),
                        "distance_km": distance,
                        "required_speed_kmh": round(required_speed),
                        "severity": "CRITICAL" if required_speed > 2000 else "HIGH",
                        "timestamp_from": prev_hit["@timestamp"],
                        "timestamp_to": curr_hit["@timestamp"]
                    })
    
    # Détecter les patterns suspects
    suspicious_patterns = []
    
    # 1. Connexions depuis trop de pays différents
    unique_countries = len(set([loc["country"] for loc in locations]))
    if unique_countries > 5:
        suspicious_patterns.append({
            "pattern": "Excessive location diversity",
            "description": f"Logins from {unique_countries} different countries",
            "severity": "HIGH"
        })
    
    # 2. Connexions nocturnes fréquentes
    night_logins = 0
    for hit in hits[:100]:  # Analyser les 100 dernières connexions
        try:
            hour = datetime.fromisoformat(hit["_source"]["@timestamp"].replace('Z', '+00:00')).hour
            if hour < 6 or hour > 22:
                night_logins += 1
        except:
            pass
    
    if night_logins > len(hits) * 0.3:  # Plus de 30% de connexions nocturnes
        suspicious_patterns.append({
            "pattern": "Frequent night-time access",
            "description": f"{night_logins} logins outside business hours",
            "severity": "MEDIUM"
        })
    
    # Calculer les statistiques globales
    total_logins = sum(loc["login_count"] for loc in locations)
    
    # Trier les localisations par nombre de connexions
    locations.sort(key=lambda x: x["login_count"], reverse=True)
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_logins": total_logins,
        "unique_locations": len(locations),
        "locations": locations,
        "impossible_travel": impossible_travels,
        "suspicious_patterns": suspicious_patterns,
        "risk_assessment": {
            "overall_risk": "CRITICAL" if impossible_travels else "HIGH" if any(loc["risk_level"] == "HIGH" for loc in locations) else "LOW",
            "recommended_action": "Immediate password reset required" if impossible_travels else "Monitor closely"
        },
        "summary": f"User {username} logged in from {len(locations)} locations with {len(impossible_travels)} impossible travel incidents"
    }

# FONCTION 2 CORRIGÉE: o365_get_failed_user_logins
def o365_get_failed_user_logins(username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les tentatives de connexion échouées pour un utilisateur Office 365.
    
    CORRECTIONS:
    - ✅ multi_match avec champs TEXT
    - ✅ Aggregations avec champs KEYWORD
    - ✅ Meilleure détection des patterns d'attaque
    """
    client = get_client()
    
    # Convertir le time_range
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
    
    # Codes d'erreur Office 365 courants
    error_code_mapping = {
        "50126": "Invalid username or password",
        "50053": "Account locked due to too many attempts",
        "50055": "Password expired",
        "50057": "Account disabled",
        "50074": "Strong authentication required (MFA)",
        "50076": "MFA required by policy",
        "50079": "User must enroll for MFA",
        "53003": "Access blocked by conditional access",
        "500121": "Authentication failed during strong auth",
        "530034": "Blocked by conditional access on device"
    }
    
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
                        # ✅ CORRECTION: multi_match avec champs TEXT
                        "multi_match": {
                            "query": username,
                            "fields": [
                                get_o365_text_field("userPrincipalName"),  # Sans .keyword
                                get_o365_text_field("UserId"),            # Sans .keyword
                                get_o365_text_field("user.email")         # Sans .keyword
                            ]
                        }
                    },
                    {
                        "bool": {
                            "should": [
                                {
                                    # ✅ CORRECTION: terms avec champs KEYWORD
                                    "terms": {
                                        get_o365_keyword_field("event.action"): [  # .keyword
                                            "UserLoginFailed",
                                            "UserLoggedInFailed",
                                            "signin-failure"
                                        ]
                                    }
                                },
                                {
                                    "term": {
                                        get_o365_keyword_field("event.outcome"): "failure"  # .keyword
                                    }
                                },
                                {
                                    "term": {
                                        get_o365_keyword_field("ResultStatus"): "Failed"  # .keyword
                                    }
                                },
                                {
                                    "exists": {
                                        "field": "status.errorCode"
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
        },
        "aggs": {
            "failure_timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "15m",
                    "min_doc_count": 1
                }
            },
            "error_codes": {
                "terms": {
                    "field": get_o365_keyword_field("status.errorCode"),  # .keyword
                    "size": 20
                }
            },
            "source_ips": {
                "terms": {
                    "field": get_o365_keyword_field("ipAddress"),  # .keyword
                    "size": 50
                },
                "aggs": {
                    "locations": {
                        "terms": {
                            "field": get_o365_keyword_field("location.countryOrRegion"),  # .keyword
                            "size": 5
                        }
                    },
                    "first_attempt": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "last_attempt": {
                        "max": {
                            "field": "@timestamp"
                        }
                    }
                }
            },
            "applications": {
                "terms": {
                    "field": get_o365_keyword_field("appDisplayName"),  # .keyword
                    "size": 20
                }
            },
            "failure_reasons": {
                "terms": {
                    "field": get_o365_keyword_field("status.failureReason"),  # .keyword
                    "size": 20
                }
            },
            "client_apps": {
                "terms": {
                    "field": get_o365_keyword_field("clientAppUsed"),  # .keyword
                    "size": 20
                }
            }
        },
        "size": 100,
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "ipAddress",
            "location.*",
            "status.*",
            "appDisplayName",
            "clientAppUsed",
            "deviceDetail.*",
            "riskState",
            "conditionalAccessStatus"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Analyser les résultats
    total_failures = result["hits"]["total"]["value"]
    failed_attempts = []
    
    # Parser les tentatives individuelles
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        
        attempt = {
            "timestamp": source.get("@timestamp"),
            "ip": source.get("ipAddress") or source.get("source", {}).get("ip"),
            "location": {
                "country": source.get("location", {}).get("countryOrRegion", "Unknown"),
                "city": source.get("location", {}).get("city", "Unknown")
            },
            "error_code": source.get("status", {}).get("errorCode"),
            "error_description": error_code_mapping.get(
                source.get("status", {}).get("errorCode"),
                source.get("status", {}).get("failureReason", "Unknown error")
            ),
            "application": source.get("appDisplayName", "Unknown"),
            "client_app": source.get("clientAppUsed", "Unknown"),
            "device": source.get("deviceDetail", {}).get("operatingSystem", "Unknown"),
            "risk_state": source.get("riskState", "none"),
            "conditional_access": source.get("conditionalAccessStatus", "notApplied")
        }
        
        failed_attempts.append(attempt)
    
    # Analyser les patterns d'attaque
    attack_patterns = []
    
    # 1. Détection de force brute (beaucoup d'échecs en peu de temps)
    timeline = result.get("aggregations", {}).get("failure_timeline", {}).get("buckets", [])
    for bucket in timeline:
        if bucket["doc_count"] > 10:  # Plus de 10 échecs en 15 minutes
            attack_patterns.append({
                "type": "Brute Force Attack",
                "timestamp": bucket["key_as_string"],
                "attempt_count": bucket["doc_count"],
                "severity": "HIGH"
            })
    
    # 2. Password spraying (même erreur depuis plusieurs IPs)
    error_codes = result.get("aggregations", {}).get("error_codes", {}).get("buckets", [])
    for error in error_codes:
        if error["key"] == "50126" and error["doc_count"] > 5:  # Invalid password
            # Vérifier si depuis plusieurs IPs
            ips_for_error = len(result.get("aggregations", {}).get("source_ips", {}).get("buckets", []))
            if ips_for_error > 3:
                attack_patterns.append({
                    "type": "Password Spraying",
                    "description": f"Same password tried from {ips_for_error} different IPs",
                    "severity": "CRITICAL"
                })
    
    # 3. Compte verrouillé
    locked_errors = [e for e in error_codes if e["key"] == "50053"]
    if locked_errors:
        attack_patterns.append({
            "type": "Account Lockout",
            "count": locked_errors[0]["doc_count"],
            "severity": "HIGH",
            "action_required": "Unlock account and reset password"
        })
    
    # Analyser les IPs sources
    suspicious_ips = []
    for ip_bucket in result.get("aggregations", {}).get("source_ips", {}).get("buckets", []):
        ip = ip_bucket["key"]
        count = ip_bucket["doc_count"]
        
        # Obtenir les pays pour cette IP
        countries = [c["key"] for c in ip_bucket.get("locations", {}).get("buckets", [])]
        
        if count > 5:  # Plus de 5 échecs depuis cette IP
            ip_info = {
                "ip": ip,
                "failure_count": count,
                "countries": countries,
                "first_attempt": ip_bucket["first_attempt"]["value_as_string"],
                "last_attempt": ip_bucket["last_attempt"]["value_as_string"],
                "risk_level": "HIGH" if count > 20 else "MEDIUM"
            }
            
            # Vérifier si l'IP est dans un pays à risque
            high_risk_countries = ["Russia", "China", "North Korea", "Iran"]
            if any(country in high_risk_countries for country in countries):
                ip_info["risk_level"] = "CRITICAL"
                ip_info["alert"] = "Login attempts from high-risk country"
            
            suspicious_ips.append(ip_info)
    
    # Calculer le score de risque global
    risk_score = 0
    risk_factors = []
    
    if total_failures > 50:
        risk_score += 3
        risk_factors.append(f"High number of failures: {total_failures}")
    elif total_failures > 20:
        risk_score += 2
        risk_factors.append(f"Moderate number of failures: {total_failures}")
    
    if attack_patterns:
        risk_score += len(attack_patterns) * 2
        risk_factors.append(f"Attack patterns detected: {len(attack_patterns)}")
    
    if any(ip["risk_level"] == "CRITICAL" for ip in suspicious_ips):
        risk_score += 3
        risk_factors.append("Login attempts from high-risk locations")
    
    # Déterminer le niveau de risque
    if risk_score >= 7:
        overall_risk = "CRITICAL"
        recommended_action = "Immediate password reset and MFA enforcement required"
    elif risk_score >= 4:
        overall_risk = "HIGH"
        recommended_action = "Password reset recommended, enable MFA"
    elif risk_score >= 2:
        overall_risk = "MEDIUM"
        recommended_action = "Monitor account closely, consider MFA"
    else:
        overall_risk = "LOW"
        recommended_action = "Continue monitoring"
    
    # Applications utilisées pour les tentatives
    apps_used = {}
    for app_bucket in result.get("aggregations", {}).get("applications", {}).get("buckets", []):
        apps_used[app_bucket["key"]] = app_bucket["doc_count"]
    
    # Types de clients utilisés
    client_types = {}
    for client_bucket in result.get("aggregations", {}).get("client_apps", {}).get("buckets", []):
        client_types[client_bucket["key"]] = client_bucket["doc_count"]
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_failures": total_failures,
        "failed_attempts": failed_attempts[:50],  # Limiter à 50 pour la lisibilité
        "attack_patterns": attack_patterns,
        "suspicious_ips": suspicious_ips,
        "applications_targeted": apps_used,
        "client_types": client_types,
        "error_distribution": {
            error["key"]: {
                "count": error["doc_count"],
                "description": error_code_mapping.get(error["key"], "Unknown error")
            }
            for error in error_codes
        },
        "risk_assessment": {
            "risk_level": overall_risk,
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "recommended_action": recommended_action
        },
        "summary": f"User {username} had {total_failures} failed login attempts in {time_range}"
    }

# FONCTION 3 CORRIGÉE: o365_get_successful_user_logins
def o365_get_successful_user_logins(username: str, time_range: str = "24h") -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les connexions réussies d'un utilisateur Office 365 avec contexte enrichi.
    
    CORRECTIONS:
    - ✅ Utilisation correcte des champs text/keyword
    - ✅ Requêtes optimisées
    - ✅ Analyse MFA et compliance améliorée
    """
    client = get_client()
    
    # Convertir le time_range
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
                        # ✅ CORRECTION: multi_match avec champs TEXT
                        "multi_match": {
                            "query": username,
                            "fields": [
                                get_o365_text_field("userPrincipalName"),  # Sans .keyword
                                get_o365_text_field("UserId"),            # Sans .keyword
                                get_o365_text_field("user.email")         # Sans .keyword
                            ]
                        }
                    },
                    {
                        "bool": {
                            "should": [
                                {
                                    # ✅ CORRECTION: terms avec champs KEYWORD
                                    "terms": {
                                        get_o365_keyword_field("event.action"): [  # .keyword
                                            "UserLoggedIn",
                                            "UserLoginSucceeded",
                                            "signin"
                                        ]
                                    }
                                },
                                {
                                    "term": {
                                        get_o365_keyword_field("event.outcome"): "success"  # .keyword
                                    }
                                },
                                {
                                    "term": {
                                        get_o365_keyword_field("ResultStatus"): "Succeeded"  # .keyword
                                    }
                                }
                            ]
                        }
                    }
                ],
                "must_not": [
                    {
                        "exists": {
                            "field": "status.errorCode"
                        }
                    }
                ]
            }
        },
        "aggs": {
            "mfa_usage": {
                "terms": {
                    "field": get_o365_keyword_field("authenticationRequirement"),  # .keyword
                    "size": 10
                }
            },
            "device_compliance": {
                "terms": {
                    "field": get_o365_keyword_field("deviceDetail.isCompliant"),  # .keyword
                    "size": 10
                }
            },
            "device_management": {
                "terms": {
                    "field": get_o365_keyword_field("deviceDetail.isManaged"),  # .keyword
                    "size": 10
                }
            },
            "applications": {
                "terms": {
                    "field": get_o365_keyword_field("appDisplayName"),  # .keyword
                    "size": 50
                },
                "aggs": {
                    "first_use": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "access_count": {
                        "value_count": {
                            "field": "@timestamp"
                        }
                    }
                }
            },
            "devices": {
                "composite": {
                    "sources": [
                        {"device_id": {"terms": {"field": get_o365_keyword_field("deviceDetail.deviceId")}}},  # .keyword
                        {"os": {"terms": {"field": get_o365_keyword_field("deviceDetail.operatingSystem")}}},  # .keyword
                        {"browser": {"terms": {"field": get_o365_keyword_field("deviceDetail.browser")}}}     # .keyword
                    ],
                    "size": 100
                }
            },
            "hourly_pattern": {
                "date_histogram": {
                    "field": "@timestamp",
                    "calendar_interval": "hour",
                    "min_doc_count": 0
                }
            },
            "conditional_access": {
                "terms": {
                    "field": get_o365_keyword_field("conditionalAccessStatus"),  # .keyword
                    "size": 20
                }
            },
            "risk_levels": {
                "terms": {
                    "field": get_o365_keyword_field("riskLevelDuringSignIn"),  # .keyword
                    "size": 10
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
        ]
    }
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les résultats
    total_logins = result["hits"]["total"]["value"]
    successful_logins = []
    
    # Analyser chaque connexion
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        
        login_info = {
            "timestamp": source.get("@timestamp"),
            "ip": source.get("ipAddress") or source.get("source", {}).get("ip"),
            "location": {
                "country": source.get("location", {}).get("countryOrRegion", "Unknown"),
                "city": source.get("location", {}).get("city", "Unknown"),
                "coordinates": source.get("geo", {}).get("location")
            },
            "application": source.get("appDisplayName", "Unknown"),
            "client_app": source.get("clientAppUsed", "Unknown"),
            "device": {
                "id": source.get("deviceDetail", {}).get("deviceId"),
                "os": source.get("deviceDetail", {}).get("operatingSystem", "Unknown"),
                "browser": source.get("deviceDetail", {}).get("browser", "Unknown"),
                "is_compliant": source.get("deviceDetail", {}).get("isCompliant", False),
                "is_managed": source.get("deviceDetail", {}).get("isManaged", False)
            },
            "authentication": {
                "mfa_used": source.get("authenticationRequirement") == "multiFactorAuthentication",
                "method": source.get("authenticationMethodsUsed", []),
                "strength": source.get("authenticationStrength")
            },
            "risk": {
                "level": source.get("riskLevelDuringSignIn", "none"),
                "state": source.get("riskState", "none"),
                "details": source.get("riskDetail", "none")
            },
            "conditional_access": source.get("conditionalAccessStatus", "notApplied")
        }
        
        successful_logins.append(login_info)
    
    # Analyser les statistiques d'authentification
    mfa_stats = {
        "total_with_mfa": 0,
        "total_without_mfa": 0,
        "mfa_percentage": 0
    }
    
    for bucket in result.get("aggregations", {}).get("mfa_usage", {}).get("buckets", []):
        if bucket["key"] == "multiFactorAuthentication":
            mfa_stats["total_with_mfa"] = bucket["doc_count"]
        else:
            mfa_stats["total_without_mfa"] += bucket["doc_count"]
    
    if total_logins > 0:
        mfa_stats["mfa_percentage"] = round((mfa_stats["total_with_mfa"] / total_logins) * 100, 2)
    
    # Analyser la conformité des appareils
    device_compliance = {
        "compliant_devices": 0,
        "non_compliant_devices": 0,
        "managed_devices": 0,
        "unmanaged_devices": 0
    }
    
    for bucket in result.get("aggregations", {}).get("device_compliance", {}).get("buckets", []):
        if bucket["key"] == 1 or bucket["key"] == "true":
            device_compliance["compliant_devices"] = bucket["doc_count"]
        else:
            device_compliance["non_compliant_devices"] = bucket["doc_count"]
    
    for bucket in result.get("aggregations", {}).get("device_management", {}).get("buckets", []):
        if bucket["key"] == 1 or bucket["key"] == "true":
            device_compliance["managed_devices"] = bucket["doc_count"]
        else:
            device_compliance["unmanaged_devices"] = bucket["doc_count"]
    
    # Identifier les applications tierces suspectes
    suspicious_apps = []
    known_microsoft_apps = [
        "Microsoft Office", "Microsoft Teams", "Outlook Web App", "Office 365",
        "SharePoint", "OneDrive", "Exchange", "Azure Portal", "Power BI"
    ]
    
    for app_bucket in result.get("aggregations", {}).get("applications", {}).get("buckets", []):
        app_name = app_bucket["key"]
        
        # Vérifier si c'est une app tierce
        is_third_party = not any(ms_app in app_name for ms_app in known_microsoft_apps)
        
        if is_third_party:
            app_info = {
                "name": app_name,
                "access_count": app_bucket["doc_count"],
                "first_seen": app_bucket["first_use"]["value_as_string"],
                "type": "Third-party",
                "risk": "MEDIUM" if app_bucket["doc_count"] > 10 else "LOW"
            }
            
            # Vérifier les apps particulièrement suspectes
            suspicious_keywords = ["vpn", "proxy", "tor", "anonymous", "temp", "disposable"]
            if any(keyword in app_name.lower() for keyword in suspicious_keywords):
                app_info["risk"] = "HIGH"
                app_info["alert"] = "Potentially suspicious application"
            
            suspicious_apps.append(app_info)
    
    # Analyser les patterns de connexion
    connection_patterns = {
        "peak_hours": [],
        "off_hours_access": 0,
        "weekend_access": 0,
        "unusual_patterns": []
    }
    
    # Analyser l'accès en dehors des heures de bureau
    for login in successful_logins:
        try:
            login_time = datetime.fromisoformat(login["timestamp"].replace('Z', '+00:00'))
            hour = login_time.hour
            weekday = login_time.weekday()
            
            # Heures non ouvrables (avant 7h ou après 19h)
            if hour < 7 or hour > 19:
                connection_patterns["off_hours_access"] += 1
            
            # Week-end (samedi=5, dimanche=6)
            if weekday >= 5:
                connection_patterns["weekend_access"] += 1
        except:
            pass
    
    # Détecter les patterns inhabituels
    if connection_patterns["off_hours_access"] > total_logins * 0.4:
        connection_patterns["unusual_patterns"].append({
            "type": "Excessive off-hours access",
            "percentage": round((connection_patterns["off_hours_access"] / total_logins) * 100, 2),
            "severity": "MEDIUM"
        })
    
    # Analyser les niveaux de risque
    risk_summary = {
        "high_risk_logins": 0,
        "medium_risk_logins": 0,
        "low_risk_logins": 0
    }
    
    for risk_bucket in result.get("aggregations", {}).get("risk_levels", {}).get("buckets", []):
        risk_level = risk_bucket["key"]
        count = risk_bucket["doc_count"]
        
        if risk_level in ["high", "HIGH"]:
            risk_summary["high_risk_logins"] = count
        elif risk_level in ["medium", "MEDIUM"]:
            risk_summary["medium_risk_logins"] = count
        else:
            risk_summary["low_risk_logins"] += count
    
    # Recommandations de sécurité
    security_recommendations = []
    
    if mfa_stats["mfa_percentage"] < 90:
        security_recommendations.append({
            "issue": "Low MFA adoption",
            "current": f"{mfa_stats['mfa_percentage']}% of logins use MFA",
            "recommendation": "Enforce MFA for all users",
            "priority": "HIGH"
        })
    
    if device_compliance["non_compliant_devices"] > 0:
        security_recommendations.append({
            "issue": "Non-compliant devices detected",
            "count": device_compliance["non_compliant_devices"],
            "recommendation": "Block access from non-compliant devices",
            "priority": "HIGH"
        })
    
    if suspicious_apps:
        security_recommendations.append({
            "issue": "Third-party applications detected",
            "count": len(suspicious_apps),
            "recommendation": "Review and restrict third-party app permissions",
            "priority": "MEDIUM"
        })
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_successful_logins": total_logins,
        "login_details": successful_logins[:100],  # Limiter pour la lisibilité
        "authentication_stats": {
            "mfa": mfa_stats,
            "device_compliance": device_compliance,
            "risk_levels": risk_summary
        },
        "applications": {
            "total_apps_used": len(result.get("aggregations", {}).get("applications", {}).get("buckets", [])),
            "suspicious_third_party_apps": suspicious_apps
        },
        "connection_patterns": connection_patterns,
        "security_recommendations": security_recommendations,
        "summary": f"User {username} had {total_logins} successful logins with {mfa_stats['mfa_percentage']}% using MFA"
    }

# FONCTION 4 CORRIGÉE: o365_get_user_sessions
def o365_get_user_sessions(username: str, time_range: str = "24h", include_active_only: bool = False) -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les sessions (actives et terminées) d'un utilisateur Office 365.
    
    CORRECTIONS:
    - ✅ Utilisation correcte des champs text/keyword
    - ✅ Aggregations corrigées
    """
    client = get_client()
    
    # Convertir le time_range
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
    
    # Requête pour récupérer tous les événements de session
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
                        # ✅ CORRECTION: multi_match avec champs TEXT
                        "multi_match": {
                            "query": username,
                            "fields": [
                                get_o365_text_field("userPrincipalName"),  # Sans .keyword
                                get_o365_text_field("UserId"),            # Sans .keyword
                                get_o365_text_field("user.email")         # Sans .keyword
                            ]
                        }
                    }
                ]
            }
        },
        "aggs": {
            "sessions": {
                "terms": {
                    "field": get_o365_keyword_field("correlationId"),  # ✅ .keyword pour aggregation
                    "size": 100
                },
                "aggs": {
                    "session_start": {
                        "min": {
                            "field": "@timestamp"
                        }
                    },
                    "session_end": {
                        "max": {
                            "field": "@timestamp"
                        }
                    },
                    "event_count": {
                        "value_count": {
                            "field": "@timestamp"
                        }
                    },
                    "apps_used": {
                        "terms": {
                            "field": get_o365_keyword_field("appDisplayName"),  # ✅ .keyword
                            "size": 20
                        }
                    },
                    "operations": {
                        "terms": {
                            "field": get_o365_keyword_field("Operation"),  # ✅ .keyword
                            "size": 50
                        }
                    },
                    "devices": {
                        "terms": {
                            "field": get_o365_keyword_field("deviceDetail.deviceId"),  # ✅ .keyword
                            "size": 5
                        }
                    },
                    "locations": {
                        "terms": {
                            "field": get_o365_keyword_field("location.city"),  # ✅ .keyword
                            "size": 10
                        }
                    },
                    "data_accessed": {
                        "sum": {
                            "field": "ExtendedProperties.Data_Size"
                        }
                    }
                }
            }
        },
        "size": 0  # On utilise seulement les agrégations
    }
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les sessions
    sessions = []
    active_sessions = []
    suspicious_sessions = []
    
    for session_bucket in result.get("aggregations", {}).get("sessions", {}).get("buckets", []):
        session_id = session_bucket["key"]
        
        # Calculer la durée de la session
        start = datetime.fromisoformat(session_bucket["session_start"]["value_as_string"].replace('Z', '+00:00'))
        end = datetime.fromisoformat(session_bucket["session_end"]["value_as_string"].replace('Z', '+00:00'))
        duration = end - start
        
        # Déterminer si la session est active (dernière activité < 30 min)
        is_active = (now - end).total_seconds() < 1800  # 30 minutes
        
        # Collecter les informations de la session
        session_info = {
            "session_id": session_id,
            "start_time": session_bucket["session_start"]["value_as_string"],
            "end_time": session_bucket["session_end"]["value_as_string"],
            "duration": {
                "hours": int(duration.total_seconds() // 3600),
                "minutes": int((duration.total_seconds() % 3600) // 60),
                "total_minutes": int(duration.total_seconds() // 60)
            },
            "is_active": is_active,
            "event_count": int(session_bucket["event_count"]["value"]),
            "applications_accessed": [app["key"] for app in session_bucket["apps_used"]["buckets"]],
            "operations_performed": {
                op["key"]: op["doc_count"] 
                for op in session_bucket["operations"]["buckets"][:10]  # Top 10 operations
            },
            "devices": [dev["key"] for dev in session_bucket["devices"]["buckets"]],
            "locations": [loc["key"] for loc in session_bucket["locations"]["buckets"]],
            "data_volume_mb": round(session_bucket["data_accessed"]["value"] / (1024 * 1024), 2) if session_bucket["data_accessed"]["value"] else 0
        }
        
        # Évaluer les risques de la session
        risk_indicators = []
        risk_score = 0
        
        # 1. Session trop longue (> 12 heures)
        if session_info["duration"]["total_minutes"] > 720:
            risk_indicators.append("Unusually long session")
            risk_score += 2
        
        # 2. Trop d'événements (possible automatisation)
        events_per_minute = session_info["event_count"] / max(session_info["duration"]["total_minutes"], 1)
        if events_per_minute > 10:
            risk_indicators.append(f"High activity rate: {events_per_minute:.1f} events/min")
            risk_score += 3
        
        # 3. Multiples devices dans la même session
        if len(session_info["devices"]) > 1:
            risk_indicators.append(f"Multiple devices in same session: {len(session_info['devices'])}")
            risk_score += 2
        
        # 4. Multiples locations
        if len(session_info["locations"]) > 1:
            risk_indicators.append(f"Multiple locations in same session: {session_info['locations']}")
            risk_score += 3
        
        # 5. Volume de données élevé
        if session_info["data_volume_mb"] > 500:
            risk_indicators.append(f"High data volume: {session_info['data_volume_mb']} MB")
            risk_score += 2
        
        # 6. Operations suspectes
        suspicious_ops = ["Delete", "Remove", "Export", "Download", "Forward"]
        for op in session_info["operations_performed"]:
            if any(susp in op for susp in suspicious_ops):
                risk_indicators.append(f"Suspicious operation: {op}")
                risk_score += 1
        
        # Ajouter l'évaluation du risque
        if risk_score >= 5:
            session_info["risk_level"] = "HIGH"
            session_info["risk_indicators"] = risk_indicators
            suspicious_sessions.append(session_info)
        elif risk_score >= 2:
            session_info["risk_level"] = "MEDIUM"
            session_info["risk_indicators"] = risk_indicators
        else:
            session_info["risk_level"] = "LOW"
        
        # Ajouter aux listes appropriées
        if is_active:
            active_sessions.append(session_info)
        
        if not include_active_only or is_active:
            sessions.append(session_info)
    
    # Analyser les patterns de session
    session_patterns = {
        "concurrent_sessions": [],
        "rapid_reconnections": [],
        "abnormal_durations": []
    }
    
    # Détecter les sessions concurrentes
    for i, session1 in enumerate(sessions):
        for session2 in sessions[i+1:]:
            # Vérifier si les sessions se chevauchent
            start1 = datetime.fromisoformat(session1["start_time"].replace('Z', '+00:00'))
            end1 = datetime.fromisoformat(session1["end_time"].replace('Z', '+00:00'))
            start2 = datetime.fromisoformat(session2["start_time"].replace('Z', '+00:00'))
            end2 = datetime.fromisoformat(session2["end_time"].replace('Z', '+00:00'))
            
            if (start1 <= start2 <= end1) or (start2 <= start1 <= end2):
                session_patterns["concurrent_sessions"].append({
                    "session1": session1["session_id"],
                    "session2": session2["session_id"],
                    "overlap_period": f"{max(start1, start2)} to {min(end1, end2)}",
                    "severity": "HIGH"
                })
    
    # Statistiques globales
    total_sessions = len(sessions)
    total_active = len(active_sessions)
    avg_duration = sum(s["duration"]["total_minutes"] for s in sessions) / total_sessions if total_sessions > 0 else 0
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "total_sessions": total_sessions,
        "active_sessions_count": total_active,
        "sessions": sessions,
        "active_sessions": active_sessions,
        "suspicious_sessions": suspicious_sessions,
        "session_patterns": session_patterns,
        "statistics": {
            "average_session_duration_minutes": round(avg_duration, 2),
            "longest_session_minutes": max((s["duration"]["total_minutes"] for s in sessions), default=0),
            "total_data_accessed_mb": sum(s["data_volume_mb"] for s in sessions),
            "unique_applications": len(set(app for s in sessions for app in s["applications_accessed"])),
            "unique_devices": len(set(dev for s in sessions for dev in s["devices"]))
        },
        "summary": f"User {username} had {total_sessions} sessions ({total_active} active) in {time_range}"
    }

# FONCTION 5 CORRIGÉE: o365_get_user_actions
def o365_get_user_actions(username: str, time_range: str = "24h", action_filter: Optional[str] = None) -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les actions effectuées par un utilisateur dans Office 365.
    
    CORRECTIONS:
    - ✅ Utilisation correcte des champs text/keyword
    - ✅ Aggregations optimisées
    - ✅ Meilleure détection d'exfiltration
    """
    client = get_client()
    
    # Convertir le time_range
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
    
    # Mapping des types d'actions Office 365
    action_categories = {
        "download": ["FileDownloaded", "FileAccessed", "FileAccessedExtended", "FileSyncDownloadedFull"],
        "delete": ["FileDeleted", "FileRecycled", "HardDelete", "SoftDelete", "FolderDeleted"],
        "share": ["FileShared", "SharingSet", "AnonymousLinkCreated", "SecureLinkCreated", "SharingInvitationCreated"],
        "email": ["MailboxLogin", "SendAs", "SendOnBehalf", "MessageBind", "FolderBind", "New-InboxRule", "Set-InboxRule"],
        "admin": ["Add member to role", "Remove member from role", "Set-Mailbox", "New-Mailbox", "Reset user password"]
    }
    
    # Construire le filtre d'actions
    action_terms = []
    if action_filter and action_filter in action_categories:
        action_terms = action_categories[action_filter]
    else:
        # Inclure toutes les actions
        action_terms = [action for actions in action_categories.values() for action in actions]
    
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
                        # ✅ CORRECTION: multi_match avec champs TEXT
                        "multi_match": {
                            "query": username,
                            "fields": [
                                get_o365_text_field("UserId"),            # Sans .keyword
                                get_o365_text_field("userPrincipalName"), # Sans .keyword
                                get_o365_text_field("user.email")         # Sans .keyword
                            ]
                        }
                    },
                    {
                        # ✅ CORRECTION: terms avec champs KEYWORD
                        "terms": {
                            get_o365_keyword_field("Operation"): action_terms  # Operation.keyword
                        }
                    }
                ]
            }
        },
        "aggs": {
            "actions_timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 1
                }
            },
            "action_types": {
                "terms": {
                    "field": get_o365_keyword_field("Operation"),  # ✅ .keyword
                    "size": 100
                },
                "aggs": {
                    "workloads": {
                        "terms": {
                            "field": get_o365_keyword_field("Workload"),  # ✅ .keyword
                            "size": 10
                        }
                    }
                }
            },
            "files_accessed": {
                "cardinality": {
                    "field": get_o365_keyword_field("SourceFileName"),  # ✅ .keyword
                    "precision_threshold": 1000
                }
            },
            "file_extensions": {
                "terms": {
                    "field": get_o365_keyword_field("SourceFileExtension"),  # ✅ .keyword
                    "size": 20
                }
            },
            "target_users": {
                "terms": {
                    "field": get_o365_keyword_field("TargetUserOrGroupName"),  # ✅ .keyword
                    "size": 50
                }
            },
            "client_ips": {
                "terms": {
                    "field": get_o365_keyword_field("ClientIP"),  # ✅ .keyword
                    "size": 20
                }
            },
            "result_status": {
                "terms": {
                    "field": get_o365_keyword_field("ResultStatus"),  # ✅ .keyword
                    "size": 10
                }
            },
            "sensitive_files": {
                "filters": {
                    "filters": {
                        "confidential": {
                            "match": {
                                get_o365_text_field("SourceFileName"): "confidential"  # ✅ Text field pour match
                            }
                        },
                        "financial": {
                            "match": {
                                get_o365_text_field("SourceFileName"): "financial"  # ✅ Text field
                            }
                        },
                        "personal": {
                            "match": {
                                get_o365_text_field("SourceFileName"): "personal"  # ✅ Text field
                            }
                        },
                        "password": {
                            "match": {
                                get_o365_text_field("SourceFileName"): "password"  # ✅ Text field
                            }
                        }
                    }
                }
            }
        },
        "size": 500,
        "sort": [
            {
                "@timestamp": {
                    "order": "desc"
                }
            }
        ],
        "_source": [
            "@timestamp",
            "Operation",
            "Workload",
            "UserId",
            "ClientIP",
            "SourceFileName",
            "SourceFileExtension",
            "SourceRelativeUrl",
            "ItemType",
            "UserAgent",
            "ResultStatus",
            "TargetUserOrGroupName",
            "SiteUrl",
            "ObjectId",
            "EventData"
        ]
    }
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "username": username,
            "time_range": time_range
        }
    
    # Parser les actions
    total_actions = result["hits"]["total"]["value"]
    actions = []
    
    # Actions à haut risque
    high_risk_actions = {
        "New-InboxRule": "Email forwarding rule created",
        "Set-InboxRule": "Email forwarding rule modified",
        "HardDelete": "Permanent deletion",
        "Add member to role": "Administrative privilege granted",
        "Reset user password": "Password reset performed",
        "AnonymousLinkCreated": "Public sharing link created",
        "FileDeleted": "File deletion",
        "Set-Mailbox": "Mailbox settings modified"
    }
    
    # Analyser chaque action
    data_exfiltration_indicators = []
    suspicious_email_rules = []
    admin_actions = []
    file_operations = {
        "downloads": [],
        "deletions": [],
        "shares": []
    }
    
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        
        action = {
            "timestamp": source.get("@timestamp"),
            "operation": source.get("Operation"),
            "workload": source.get("Workload"),  # Exchange, SharePoint, OneDrive, etc.
            "source_ip": source.get("ClientIP"),
            "result": source.get("ResultStatus", "Unknown"),
            "user_agent": source.get("UserAgent"),
            "details": {}
        }
        
        # Détails spécifiques selon le type d'action
        operation = source.get("Operation", "")
        
        # Actions sur les fichiers
        if "File" in operation or operation in ["FileAccessed", "FileDownloaded", "FileDeleted", "FileShared"]:
            action["details"] = {
                "file_name": source.get("SourceFileName"),
                "file_extension": source.get("SourceFileExtension"),
                "file_path": source.get("SourceRelativeUrl"),
                "site_url": source.get("SiteUrl")
            }
            
            # Catégoriser l'action
            if "Download" in operation or "Accessed" in operation:
                file_operations["downloads"].append(action)
            elif "Delete" in operation:
                file_operations["deletions"].append(action)
            elif "Share" in operation:
                file_operations["shares"].append(action)
            
            # Vérifier les fichiers sensibles
            file_name = (source.get("SourceFileName") or "").lower()
            sensitive_keywords = ["password", "confidential", "secret", "financial", "salary", "ssn", "credit"]
            if any(keyword in file_name for keyword in sensitive_keywords):
                action["risk_indicator"] = "Sensitive file accessed"
                action["risk_level"] = "HIGH"
        
        # Actions email
        elif operation in ["New-InboxRule", "Set-InboxRule"]:
            # Extraire les détails de la règle
            event_data = source.get("EventData", {})
            action["details"] = {
                "rule_name": event_data.get("RuleName"),
                "conditions": event_data.get("RuleCondition"),
                "actions": event_data.get("RuleActions")
            }
            
            # Vérifier si c'est une règle de transfert suspecte
            if any(keyword in str(event_data).lower() for keyword in ["forward", "redirect", "external"]):
                suspicious_email_rules.append(action)
                action["risk_indicator"] = "Email forwarding rule"
                action["risk_level"] = "CRITICAL"
        
        # Actions administratives
        elif any(admin_op in operation for admin_op in ["Add member to role", "Remove member", "Set-", "New-", "Reset"]):
            action["details"] = {
                "target_user": source.get("TargetUserOrGroupName"),
                "object_id": source.get("ObjectId")
            }
            admin_actions.append(action)
            action["risk_level"] = "HIGH"
        
        # Évaluer le risque de l'action
        if operation in high_risk_actions:
            action["risk_description"] = high_risk_actions[operation]
            if "risk_level" not in action:
                action["risk_level"] = "MEDIUM"
        
        actions.append(action)
    
    # Détecter les patterns d'exfiltration de données
    download_timeline = {}
    for download in file_operations["downloads"]:
        hour = download["timestamp"][:13]  # Format: 2025-01-20T10
        download_timeline[hour] = download_timeline.get(hour, 0) + 1
    
    # Détecter les téléchargements massifs (>50 fichiers en 1 heure)
    for hour, count in download_timeline.items():
        if count > 50:
            data_exfiltration_indicators.append({
                "type": "Mass download detected",
                "timestamp": hour,
                "file_count": count,
                "severity": "CRITICAL"
            })
    
    # Analyser la timeline des actions
    activity_bursts = []
    for bucket in result.get("aggregations", {}).get("actions_timeline", {}).get("buckets", []):
        if bucket["doc_count"] > 100:  # Plus de 100 actions en 1 heure
            activity_bursts.append({
                "timestamp": bucket["key_as_string"],
                "action_count": bucket["doc_count"],
                "severity": "HIGH"
            })
    
    # Statistiques par type d'action
    action_summary = {}
    for action_bucket in result.get("aggregations", {}).get("action_types", {}).get("buckets", []):
        operation = action_bucket["key"]
        workloads = [w["key"] for w in action_bucket["workloads"]["buckets"]]
        
        action_summary[operation] = {
            "count": action_bucket["doc_count"],
            "workloads": workloads,
            "risk_level": "HIGH" if operation in high_risk_actions else "LOW"
        }
    
    # Analyser les extensions de fichiers
    file_extensions = {}
    suspicious_extensions = [".exe", ".zip", ".rar", ".7z", ".bat", ".cmd", ".ps1", ".vbs"]
    
    for ext_bucket in result.get("aggregations", {}).get("file_extensions", {}).get("buckets", []):
        extension = ext_bucket["key"]
        count = ext_bucket["doc_count"]
        file_extensions[extension] = count
        
        if extension in suspicious_extensions:
            data_exfiltration_indicators.append({
                "type": f"Suspicious file type accessed: {extension}",
                "count": count,
                "severity": "MEDIUM"
            })
    
    # Calculer le score de risque global
    risk_score = 0
    risk_factors = []
    
    if data_exfiltration_indicators:
        risk_score += len(data_exfiltration_indicators) * 3
        risk_factors.append(f"{len(data_exfiltration_indicators)} data exfiltration indicators")
    
    if suspicious_email_rules:
        risk_score += len(suspicious_email_rules) * 5
        risk_factors.append(f"{len(suspicious_email_rules)} suspicious email rules")
    
    if admin_actions:
        risk_score += len(admin_actions) * 2
        risk_factors.append(f"{len(admin_actions)} administrative actions")
    
    if activity_bursts:
        risk_score += len(activity_bursts) * 2
        risk_factors.append(f"{len(activity_bursts)} activity bursts detected")
    
    # Déterminer le niveau de risque global
    if risk_score >= 10:
        overall_risk = "CRITICAL"
        recommendation = "Immediate investigation required - possible insider threat or account compromise"
    elif risk_score >= 5:
        overall_risk = "HIGH"
        recommendation = "Urgent review needed - suspicious activity patterns detected"
    elif risk_score >= 2:
        overall_risk = "MEDIUM"
        recommendation = "Monitor closely and review unusual activities"
    else:
        overall_risk = "LOW"
        recommendation = "Normal activity patterns"
    
    return {
        "success": True,
        "username": username,
        "time_range": time_range,
        "action_filter": action_filter or "all",
        "total_actions": total_actions,
        "actions": actions[:200],  # Limiter pour la lisibilité
        "action_summary": action_summary,
        "file_operations": {
            "total_downloads": len(file_operations["downloads"]),
            "total_deletions": len(file_operations["deletions"]),
            "total_shares": len(file_operations["shares"]),
            "file_extensions": file_extensions
        },
        "risk_indicators": {
            "data_exfiltration": data_exfiltration_indicators,
            "suspicious_email_rules": suspicious_email_rules,
            "admin_actions": admin_actions[:10],  # Top 10
            "activity_bursts": activity_bursts
        },
        "risk_assessment": {
            "risk_level": overall_risk,
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "recommendation": recommendation
        },
        "unique_metrics": {
            "unique_files_accessed": int(result.get("aggregations", {}).get("files_accessed", {}).get("value", 0)),
            "unique_ips": len(result.get("aggregations", {}).get("client_ips", {}).get("buckets", [])),
            "target_users_affected": len(result.get("aggregations", {}).get("target_users", {}).get("buckets", []))
        },
        "summary": f"User {username} performed {total_actions} actions with risk level: {overall_risk}"
    }

# FONCTION 6 CORRIGÉE: o365_get_user_session_actions
def o365_get_user_session_actions(session_id: str, username: Optional[str] = None) -> Dict[str, Any]:
    """
    CORRIGÉ: Récupère toutes les actions effectuées durant une session spécifique.
    
    CORRECTIONS:
    - ✅ Utilisation correcte des champs text/keyword
    - ✅ Terme exact pour correlationId
    """
    client = get_client()
    
    # Requête pour récupérer tous les événements de la session
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        # ✅ CORRECTION: term avec champ KEYWORD pour recherche exacte
                        "term": {
                            get_o365_keyword_field("correlationId"): session_id  # correlationId.keyword
                        }
                    }
                ]
            }
        },
        "aggs": {
            "session_timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1m",
                    "min_doc_count": 1
                }
            },
            "unique_operations": {
                "cardinality": {
                    "field": get_o365_keyword_field("Operation")  # ✅ .keyword
                }
            },
            "workloads": {
                "terms": {
                    "field": get_o365_keyword_field("Workload"),  # ✅ .keyword
                    "size": 20
                }
            },
            "ips_used": {
                "terms": {
                    "field": get_o365_keyword_field("ClientIP"),  # ✅ .keyword
                    "size": 20
                }
            },
            "session_bounds": {
                "stats": {
                    "field": "@timestamp"
                }
            }
        },
        "size": 1000,  # Récupérer tous les événements
        "sort": [
            {
                "@timestamp": {
                    "order": "asc"
                }
            }
        ]
    }
    
    # Ajouter le filtre utilisateur si spécifié
    if username:
        query["query"]["bool"]["must"].append({
            # ✅ CORRECTION: multi_match avec champs TEXT
            "multi_match": {
                "query": username,
                "fields": [
                    get_o365_text_field("UserId"),            # Sans .keyword
                    get_o365_text_field("userPrincipalName")  # Sans .keyword
                ]
            }
        })
    
    # Exécuter la requête
    result = client.search(query)
    
    if "error" in result:
        return {
            "success": False,
            "error": result["error"],
            "session_id": session_id
        }
    
    # Vérifier si la session existe
    if result["hits"]["total"]["value"] == 0:
        return {
            "success": False,
            "error": "Session not found",
            "session_id": session_id
        }
    
    # Construire la timeline détaillée
    timeline = []
    iocs_extracted = {
        "ips": set(),
        "domains": set(),
        "files": set(),
        "emails": set(),
        "users": set()
    }
    
    # Analyser chaque événement
    critical_events = []
    authentication_events = []
    file_events = []
    email_events = []
    admin_events = []
    
    for hit in result.get("hits", {}).get("hits", []):
        source = hit["_source"]
        timestamp = source.get("@timestamp")
        operation = source.get("Operation", "Unknown")
        
        # Créer l'entrée de timeline
        event = {
            "timestamp": timestamp,
            "operation": operation,
            "workload": source.get("Workload"),
            "result": source.get("ResultStatus", "Unknown"),
            "details": {}
        }
        
        # Extraire les IOCs
        if source.get("ClientIP"):
            iocs_extracted["ips"].add(source["ClientIP"])
            event["source_ip"] = source["ClientIP"]
        
        # Catégoriser et enrichir selon le type d'événement
        if operation in ["UserLoggedIn", "UserLoginFailed"]:
            event["category"] = "Authentication"
            event["details"] = {
                "location": source.get("location", {}),
                "device": source.get("deviceDetail", {}),
                "mfa": source.get("authenticationRequirement") == "multiFactorAuthentication"
            }
            authentication_events.append(event)
            
        elif "File" in operation:
            event["category"] = "File Operation"
            file_name = source.get("SourceFileName", "")
            event["details"] = {
                "file": file_name,
                "path": source.get("SourceRelativeUrl"),
                "site": source.get("SiteUrl")
            }
            if file_name:
                iocs_extracted["files"].add(file_name)
            file_events.append(event)
            
            # Marquer les opérations critiques
            if operation in ["FileDeleted", "FileDownloaded"] and "confidential" in file_name.lower():
                event["severity"] = "HIGH"
                critical_events.append(event)
                
        elif operation in ["New-InboxRule", "Set-InboxRule", "SendAs", "SendOnBehalf"]:
            event["category"] = "Email Operation"
            event["details"] = source.get("EventData", {})
            email_events.append(event)
            
            # Extraire les emails cibles
            target = source.get("TargetUserOrGroupName")
            if target and "@" in target:
                iocs_extracted["emails"].add(target)
            
            # Les règles de transfert sont critiques
            if "Rule" in operation:
                event["severity"] = "CRITICAL"
                critical_events.append(event)
                
        elif any(admin_keyword in operation for admin_keyword in ["Set-", "New-", "Add member", "Remove member", "Reset"]):
            event["category"] = "Administrative Action"
            event["details"] = {
                "target": source.get("TargetUserOrGroupName"),
                "object": source.get("ObjectId")
            }
            admin_events.append(event)
            event["severity"] = "HIGH"
            critical_events.append(event)
            
            # Extraire les utilisateurs cibles
            if source.get("TargetUserOrGroupName"):
                iocs_extracted["users"].add(source["TargetUserOrGroupName"])
        
        else:
            event["category"] = "Other"
        
        timeline.append(event)
    
    # Analyser la session
    session_stats = result.get("aggregations", {}).get("session_bounds", {})
    session_start = session_stats.get("min_as_string", "Unknown")
    session_end = session_stats.get("max_as_string", "Unknown")
    
    # Calculer la durée
    duration_seconds = 0
    if session_stats.get("min") and session_stats.get("max"):
        duration_seconds = (session_stats["max"] - session_stats["min"]) / 1000
    
    # Détecter les patterns suspects
    suspicious_patterns = []
    
    # 1. Téléchargements massifs
    download_count = sum(1 for e in file_events if "Download" in e["operation"])
    if download_count > 50:
        suspicious_patterns.append({
            "pattern": "Mass download",
            "count": download_count,
            "severity": "CRITICAL"
        })
    
    # 2. Actions administratives multiples
    if len(admin_events) > 5:
        suspicious_patterns.append({
            "pattern": "Multiple administrative actions",
            "count": len(admin_events),
            "severity": "HIGH"
        })
    
    # 3. Règles email suspectes
    email_rules = [e for e in email_events if "Rule" in e["operation"]]
    if email_rules:
        suspicious_patterns.append({
            "pattern": "Email rules created/modified",
            "count": len(email_rules),
            "severity": "CRITICAL"
        })
    
    # 4. Activité après échec d'authentification
    failed_logins = [e for e in authentication_events if "Failed" in e["operation"]]
    if failed_logins and len(timeline) > len(failed_logins) + 5:
        suspicious_patterns.append({
            "pattern": "Activity after failed authentication",
            "severity": "HIGH"
        })
    
    # Reconstruire le scénario d'attaque probable
    attack_scenario = "Normal session"
    if suspicious_patterns:
        if any(p["pattern"] == "Mass download" for p in suspicious_patterns):
            attack_scenario = "Data exfiltration attempt"
        elif any(p["pattern"] == "Email rules created/modified" for p in suspicious_patterns):
            attack_scenario = "Email account compromise"
        elif any(p["pattern"] == "Multiple administrative actions" for p in suspicious_patterns):
            attack_scenario = "Privilege escalation attempt"
        else:
            attack_scenario = "Suspicious activity detected"
    
    # Créer un résumé exécutif
    executive_summary = f"""
Session ID: {session_id}
Duration: {int(duration_seconds // 60)} minutes
Total Events: {len(timeline)}
Critical Events: {len(critical_events)}
Attack Scenario: {attack_scenario}

Key Activities:
- Authentication Events: {len(authentication_events)}
- File Operations: {len(file_events)}
- Email Operations: {len(email_events)}
- Administrative Actions: {len(admin_events)}

Risk Assessment: {'CRITICAL' if critical_events or suspicious_patterns else 'NORMAL'}
"""

    return {
        "success": True,
        "session_id": session_id,
        "username": username or "All users",
        "session_info": {
            "start_time": session_start,
            "end_time": session_end,
            "duration_minutes": round(duration_seconds / 60, 2),
            "total_events": len(timeline),
            "unique_operations": int(result.get("aggregations", {}).get("unique_operations", {}).get("value", 0))
        },
        "timeline": timeline,
        "event_categories": {
            "authentication": authentication_events,
            "file_operations": file_events,
            "email_operations": email_events,
            "admin_actions": admin_events,
            "critical_events": critical_events
        },
        "iocs_extracted": {
            "ips": list(iocs_extracted["ips"]),
            "files": list(iocs_extracted["files"]),
            "emails": list(iocs_extracted["emails"]),
            "users": list(iocs_extracted["users"])
        },
        "suspicious_patterns": suspicious_patterns,
        "attack_scenario": attack_scenario,
        "executive_summary": executive_summary.strip(),
        "recommendations": [
            "Review all critical events in detail",
            "Check if extracted IOCs appear in other sessions",
            "Verify if user actions were authorized",
            "Consider resetting user credentials if compromise confirmed"
        ] if critical_events or suspicious_patterns else ["No immediate action required"]
    }

# Fonction helper pour obtenir le client
def get_client() -> O365OpenSearchClient:
    """Récupère ou crée une instance du client O365"""
    return O365OpenSearchClient()

def verify_o365_indices(client: O365OpenSearchClient) -> Dict[str, Any]:
    """Vérifie l'existence et la santé des indices O365"""
    try:
        # Vérifier quels indices existent réellement
        indices_info = client.client.cat.indices(index=O365_INDICES, format="json")
        
        healthy_indices = []
        missing_patterns = []
        
        for pattern in O365_INDICES.split(","):
            found = any(pattern.replace("*", "") in idx["index"] for idx in indices_info)
            if not found:
                missing_patterns.append(pattern)
            else:
                healthy_indices.extend([idx["index"] for idx in indices_info if pattern.replace("*", "") in idx["index"]])
        
        return {
            "success": True,
            "healthy_indices": list(set(healthy_indices)),
            "missing_patterns": missing_patterns,
            "total_docs": sum(int(idx.get("docs.count", 0)) for idx in indices_info)
        }
    except Exception as e:
        return {"success": False, "error": str(e)}