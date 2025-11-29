import os
"""
Wrapper functions for TheHive4py v2.0.0b9 to manage SOC cases via TheHive API.
Each function uses a shared `_get_api()` helper that instantiates TheHiveApi client with hardcoded URL, API key, and optional organisation.
Functions include: create_case, update_case, close_case, get_case, get_case_description,
update_case_description, merge_cases, search_cases. A `main()` demonstrates usage.
"""

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from thehive4py import TheHiveApi
from thehive4py.query.filters import Eq, Like, FilterExpr  # Pas de And/Or
from typing import List, Optional, Sequence, Union, Dict
import requests
import logging
from collections import Counter

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from collections import Counter
import logging
from thehive4py import TheHiveApi  # client entrypoint
from thehive4py.query.filters import Eq  # filter builder for queries
from thehive4py.query.filters import FilterExpr
from typing import List, Optional, Sequence, Union, Dict
logger = logging.getLogger(__name__)

import requests

# Hardcoded API configuration
_API_URL = os.getenv("THEHIVE_URL", "http://localhost:9000")
_API_KEY = os.getenv("THEHIVE_API_KEY", "")  


def _get_api(org: str = None, verify: bool = False) -> TheHiveApi:
    """
    Instantiate and return a TheHiveApi client with hardcoded credentials and optional organisation.

    :param org: optional organisation name for X-Organisation header
    :param verify: whether to verify TLS certificate
    :return: TheHiveApi instance
    """
    return TheHiveApi(url=_API_URL, apikey=_API_KEY, organisation=org, verify=verify)  # organisation header set by client citeturn10view0


def create_case(case_data: dict, org: str = None) -> dict:
    """
    Create a new case in TheHive.

    :param case_data: fields for the case (e.g. title, description, severity)
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of created case, including '_id'
    """
    api = _get_api(org)
    return api.case.create(case=case_data)  # uses case.create endpoint citeturn21view0


def update_case(case_id: str, case, org: str = None) -> dict:
    """
    Update attributes of an existing case.

    :param case_id: ID of the case to update
    :param fields: dict of fields to update (e.g. {'status': 'InProgress'})
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of updated case
    """
    api = _get_api(org)
    return api.case.update(case_id=case_id, fields=case)  # uses case.update endpoint
    

def close_case(case_id: str, org: str = None) -> dict:
    """
    Close a case by setting its status to 'Resolved'.
    Other possible values: Duplicated,Resolved,Open

    :param case_id: ID of the case to close
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of closed case
    """
    # No direct close method; update status field instead
    update_case(case_id, {"status": "Resolved"})


def get_case(case_id: str, org: str = None) -> dict:
    """
    Retrieve full details of a case. 

    :param case_id: ID of the case to fetch
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of case details
    """
    api = _get_api(org)
    return api.case.get(case_id=case_id)  # uses case.get endpoint citeturn21view0


def get_case_description(case_id: str, org: str = None) -> str:
    """
    Fetch only the description field of a case.

    :param case_id: ID of the case
    :param org: optional organisation name
    :param verify: whether to verihttp://localhost:9000/apify TLS certificate
    :return: description string
    """
    case = get_case(case_id, org)
    return case.get("description", "")


def update_case_description(case_id: str, description: str, org: str = None) -> dict:
    """
    Update the description of a case.

    :param case_id: ID of the case
    :param description: new description text
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of updated case
    """
    return update_case(case_id, {"description": description}, org)


def merge_cases(source_case_id: str, target_case_id: str, org: str = None) -> dict:
    """
    Merge one case into another.

    :param source_case_id: ID of case to merge from
    :param target_case_id: ID of case to merge into
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: JSON dict of merge job status
    """
    api = _get_api(org)
    return api.case.merge(case_ids=[source_case_id, target_case_id])  # uses case.merge endpoint


def search_cases(
    filters: Optional[FilterExpr] = None,
    sortby: dict = None,
    paginate: dict = None,
    org: str = None
) -> list:
    """
    Search for cases using arbitrary criteria.

    :param filters: dict of filter expressions (e.g. {"title": "Test"}) or full-text via {"_text_": "keyword"}
    :param sortby: optional sort specification, e.g. {"createdAt": "desc"}
    :param paginate: optional pagination spec, e.g. {"page": 1, "perPage": 10}
    :param org: optional organisation name
    :param verify: whether to verify TLS certificate
    :return: list of matching case JSON dicts
    """
    api = _get_api(org)
    # Convert dict filters into list of Query objects

    return api.case.find(filters=filters)


# --- Observable functions ---
def add_observable(case_id: str, observable: dict, org: str = None) -> dict:
    """
    Add an observable to a case.

    :param case_id: ID of the case
    :param observable: dict with observable properties (e.g. {'data': '1.2.3.4', 'dataType': 'ip'})
    :param org: optional organisation
    :param verify: TLS verification
    :return: JSON dict of created observable
    """
    api = _get_api(org)
    return api.case.create_observable(case_id=case_id, observable=observable)


def get_observables(case_id: str, org: str = None) -> list:
    """
    Retrieve observables of a case.

    :param case_id: ID of the case
    :param org: optional organisation
    :param verify: TLS verification
    :return: list of observable JSON dicts
    """
    api = _get_api(org)
    return api.case.find_observables(case_id=case_id)


# --- Task functions ---

# Ajoutez ces fonctions dans thehive_tools.py après les fonctions existantes

# Remplacez les 3 fonctions historiques dans thehive_tools.py par ces versions compatibles v2.x

def get_previous_hit_of_rule(rule_name: str, limit: int = 10, org: str = None) -> list:
    """
    Recherche les cas précédents - Version compatible thehive4py v2.x
    """
    api = _get_api(org)
    
    try:
        # Pour thehive4py v2.x, utiliser la syntaxe avec filters directement
        # Recherche par titre exact
        title_filter = Eq(field="title", value=rule_name)
        
        # Dans v2.x, pas de paramètre 'range', utiliser la pagination
        cases = []
        
        # Essai 1: Recherche avec filtre titre exact
        try:
            result = api.case.find(filters=title_filter)
            if isinstance(result, list):
                cases.extend(result[:limit])
            elif hasattr(result, '__iter__'):
                for case in result:
                    cases.append(case)
                    if len(cases) >= limit:
                        break
        except:
            pass
        
        # Si pas assez de résultats, essayer avec Like
        if len(cases) < 3:
            try:
                partial_filter = Like(field="title", value=f"*{rule_name}*")
                result = api.case.find(filters=partial_filter)
                
                # Ajouter les nouveaux cas sans doublons
                case_ids = {case.get("_id") for case in cases}
                
                if isinstance(result, list):
                    for case in result:
                        if case.get("_id") not in case_ids and len(cases) < limit:
                            cases.append(case)
                            case_ids.add(case.get("_id"))
                elif hasattr(result, '__iter__'):
                    for case in result:
                        if case.get("_id") not in case_ids and len(cases) < limit:
                            cases.append(case)
                            case_ids.add(case.get("_id"))
            except:
                pass
        
        # Dernière tentative: recherche sans filtre et filtrage manuel
        if len(cases) < 3:
            try:
                # Récupérer tous les cas récents
                all_cases = api.case.find()
                
                # Convertir en liste si nécessaire
                if not isinstance(all_cases, list):
                    all_cases = list(all_cases)
                
                # Trier par date
                all_cases.sort(key=lambda x: x.get('startDate', 0), reverse=True)
                
                # Filtrer manuellement
                case_ids = {case.get("_id") for case in cases}
                for case in all_cases:
                    if case.get("_id") not in case_ids:
                        case_title = case.get("title", "").lower()
                        if rule_name.lower() in case_title:
                            cases.append(case)
                            if len(cases) >= limit:
                                break
            except Exception as e:
                logger.error(f"Final fallback error: {str(e)}")
        
        # Enrichir les cas trouvés
        enriched_cases = []
        for case in cases[:limit]:
            enriched_case = {
                "id": case.get("_id"),
                "title": case.get("title"),
                "description": case.get("description", ""),
                "severity": case.get("severity"),
                "status": case.get("status"),
                "startDate": case.get("startDate"),
                "endDate": case.get("endDate"),
                "tags": case.get("tags", []),
                "flag": case.get("flag"),
                "resolution_status": case.get("resolutionStatus"),
                "summary": case.get("summary", ""),
                "tlp": case.get("tlp"),
                "pap": case.get("pap")
            }
            enriched_cases.append(enriched_case)
        
        return enriched_cases
        
    except Exception as e:
        logger.error(f"Error in get_previous_hit_of_rule: {str(e)}")
        return []


def get_previous_hit_of_rule_observables(rule_name: str, limit: int = 10, org: str = None) -> dict:
    """
    Récupère tous les observables des cas précédents - Compatible v2.x
    """
    api = _get_api(org)
    
    # D'abord, obtenir les cas précédents
    previous_cases = get_previous_hit_of_rule(rule_name, limit, org)
    
    # Structure pour stocker tous les observables
    all_observables = {
        "ips": set(),
        "domains": set(),
        "urls": set(),
        "hashes": set(),
        "emails": set(),
        "filenames": set(),
        "others": set(),
        "case_observable_mapping": {}
    }
    
    # Pour chaque cas, récupérer ses observables
    for case in previous_cases:
        case_id = case["id"]
        try:
            # Dans v2.x, find_observables peut ne pas avoir de paramètres range
            observables = api.case.find_observables(case_id=case_id)
            
            # Convertir en liste si nécessaire
            if not isinstance(observables, list):
                observables = list(observables)
            
            case_observables = {
                "ips": [],
                "domains": [],
                "urls": [],
                "hashes": [],
                "emails": [],
                "filenames": [],
                "others": []
            }
            
            for obs in observables:
                data = obs.get("data")
                data_type = obs.get("dataType", "").lower()
                tags = obs.get("tags", [])
                ioc_info = {
                    "value": data,
                    "tags": tags,
                    "tlp": obs.get("tlp"),
                    "case_id": case_id,
                    "case_title": case["title"]
                }
                
                # Classifier par type
                if data_type == "ip":
                    all_observables["ips"].add(data)
                    case_observables["ips"].append(ioc_info)
                elif data_type == "domain":
                    all_observables["domains"].add(data)
                    case_observables["domains"].append(ioc_info)
                elif data_type == "url":
                    all_observables["urls"].add(data)
                    case_observables["urls"].append(ioc_info)
                elif data_type in ["hash", "md5", "sha1", "sha256"]:
                    all_observables["hashes"].add(data)
                    case_observables["hashes"].append(ioc_info)
                elif data_type == "mail":
                    all_observables["emails"].add(data)
                    case_observables["emails"].append(ioc_info)
                elif data_type == "filename":
                    all_observables["filenames"].add(data)
                    case_observables["filenames"].append(ioc_info)
                else:
                    all_observables["others"].add(data)
                    case_observables["others"].append(ioc_info)
            
            all_observables["case_observable_mapping"][case_id] = case_observables
            
        except Exception as e:
            logger.error(f"Error getting observables for case {case_id}: {str(e)}")
    
    # Convertir les sets en listes et ajouter des statistiques
    result = {
        "rule_name": rule_name,
        "total_cases_analyzed": len(previous_cases),
        "observables": {
            "ips": list(all_observables["ips"]),
            "domains": list(all_observables["domains"]),
            "urls": list(all_observables["urls"]),
            "hashes": list(all_observables["hashes"]),
            "emails": list(all_observables["emails"]),
            "filenames": list(all_observables["filenames"]),
            "others": list(all_observables["others"])
        },
        "statistics": {
            "total_unique_ips": len(all_observables["ips"]),
            "total_unique_domains": len(all_observables["domains"]),
            "total_unique_urls": len(all_observables["urls"]),
            "total_unique_hashes": len(all_observables["hashes"]),
            "total_unique_emails": len(all_observables["emails"]),
            "total_unique_filenames": len(all_observables["filenames"])
        },
        "case_mapping": all_observables["case_observable_mapping"]
    }
    
    return result


def get_previous_hit_of_rule_resolution(rule_name: str, limit: int = 10, org: str = None) -> dict:
    """
    Analyse les résolutions des cas précédents - Compatible v2.x
    (Cette fonction reste identique car elle utilise get_previous_hit_of_rule)
    """
    api = _get_api(org)
    
    # Obtenir les cas précédents
    previous_cases = get_previous_hit_of_rule(rule_name, limit, org)
    
    # Structure pour analyser les résolutions
    resolutions = {
        "total_cases": len(previous_cases),
        "status_distribution": {},
        "resolution_patterns": {},
        "common_tags": {},
        "severity_distribution": {},
        "average_resolution_time": None,
        "detailed_resolutions": [],
        "recommendations": []
    }
    
    resolution_times = []
    all_tags = []
    
    for case in previous_cases:
        case_id = case["id"]
        status = case.get("status", "Unknown")
        severity = case.get("severity", 0)
        
        # Comptabiliser les statuts
        resolutions["status_distribution"][status] = resolutions["status_distribution"].get(status, 0) + 1
        
        # Comptabiliser les sévérités
        severity_label = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}.get(severity, "Unknown")
        resolutions["severity_distribution"][severity_label] = resolutions["severity_distribution"].get(severity_label, 0) + 1
        
        # Collecter les tags
        all_tags.extend(case.get("tags", []))
        
        # Calculer le temps de résolution si le cas est fermé
        if case.get("endDate") and case.get("startDate"):
            resolution_time = (case["endDate"] - case["startDate"]) / 1000 / 3600  # En heures
            resolution_times.append(resolution_time)
        
        # Extraire les patterns de résolution
        resolution_detail = {
            "case_id": case_id,
            "title": case["title"],
            "status": status,
            "severity": severity_label,
            "flag": case.get("flag"),
            "resolution_status": case.get("resolution_status"),
            "tags": case.get("tags", []),
            "summary": case.get("summary", ""),
            "description_snippet": case.get("description", "")[:500] + "..." if case.get("description") else ""
        }
        
        # Essayer d'extraire des patterns de résolution
        description = case.get("description", "").lower()
        if "false positive" in description or "faux positif" in description:
            resolution_detail["likely_false_positive"] = True
            resolutions["resolution_patterns"]["false_positive"] = resolutions["resolution_patterns"].get("false_positive", 0) + 1
        elif "malicious" in description or "malveillant" in description:
            resolution_detail["confirmed_malicious"] = True
            resolutions["resolution_patterns"]["confirmed_malicious"] = resolutions["resolution_patterns"].get("confirmed_malicious", 0) + 1
        
        resolutions["detailed_resolutions"].append(resolution_detail)
    
    # Calculer les statistiques
    if resolution_times:
        resolutions["average_resolution_time"] = {
            "hours": sum(resolution_times) / len(resolution_times),
            "min_hours": min(resolution_times),
            "max_hours": max(resolution_times)
        }
    
    # Compter les tags les plus communs
    tag_counter = Counter(all_tags)
    resolutions["common_tags"] = dict(tag_counter.most_common(10))
    
    # Générer des recommandations
    if resolutions["status_distribution"].get("Resolved", 0) > resolutions["total_cases"] * 0.8:
        resolutions["recommendations"].append("Cette alerte est généralement résolue rapidement (80%+ taux de résolution)")
    
    if resolutions["resolution_patterns"].get("false_positive", 0) > resolutions["total_cases"] * 0.5:
        resolutions["recommendations"].append("Attention: Plus de 50% des cas précédents étaient des faux positifs")
    
    if resolutions["severity_distribution"].get("Critical", 0) > 0:
        resolutions["recommendations"].append(f"Cette alerte a généré {resolutions['severity_distribution'].get('Critical', 0)} cas critiques dans le passé")
    
    return resolutions

def create_case_task(case_id: str, title: str, description: str = "", status: str = "Waiting", owner: Optional[str] = None) -> Dict:
    """Create a task in a case"""
    url = f"{_API_URL}/api/case/{case_id}/task"

    headers = {
        'Authorization': f'Bearer {_API_KEY}',
        'Content-Type': 'application/json'
    }
        
    payload = {
        "title": title,
        "description": description,
        "status": status
    }
        
    if owner:
        payload["owner"] = owner
        
    response = requests.post(url, headers=headers, json=payload, verify=False)
    response.raise_for_status()
    return response.json()

# --- Case flagging ---
def flag_case(case_id: str, flag: bool = True, org: str = None) -> dict:
    """
    Add a flag to a case (e.g. "false-positive", "true-positive").

    :param case_id: ID of the case
    :param flag: flag string
    :param org: optional organisation
    :param verify: TLS verification
    :return: JSON dict of updated case
    """
    return update_case(case_id, {"flag": flag}, org)


# Example main to test all functions
if __name__ == "__main__":
    org = None
    # 1. Create a new case
    #case = create_case({"title": "Test", "description": "desc"}, org)
    #cid = case["_id"]

    # 2. Get the case
    #print("Created case:", get_case(cid, org))

    # 3. Update description
    #update_case_description(cid, "Updated description", org)
    #print("After desc update:", get_case_description(cid, org))

    # 4. Close
    #close_case(cid, org)
    #print("After close status:", get_case(cid, org)["status"])

    # 5. Search
    #results = search_cases({"_text_": "Test"}, org=org)
    #print(f"Search found {len(results)} cases.")

    # 6. Merge (self-merge demo)
    #merge_cases(cid, cid, org)
    #print("Merge requested.")


    #c1 = create_case({"title": "case #1 to find", "description": "a case to find", "tags": ["antivirus"]}, org)
    #c2 = create_case({"title": "case #2 to find", "description": "a case to find", "tags": ["phishing"]}, org)

    #merge_cases(c1['_id'], c2['_id'])

    # 2. Build filters as per docs
    
    #filters = Eq(field="tags", value="antivirus") | Eq(field="tags", value="phishing")
    # 3. Search
    #cases = search_cases(filters=filters)
    #print(f"Fetched {len(cases)} cases matching antivirus or phishing tags.")
    #import json
    #for _case in cases:
    #    print(json.dumps(_case, indent=4))

    #merge_cases(cid, cid, org)
    #print("Merge requested.")

    c = create_case({"title": "MySuperDuperCaseWithTasksAndFlag", "description": "Test observables", "tags": ["llm"]}, org)
    cid = c['_id']

    flag_case(cid)

    # Add and fetch observables
    #obs = add_observable(cid, {"data": "8.8.8.8", "dataType": "ip"}, org)
    #print(get_observables(cid, org))

    # Create a follow-up task
    t = create_case_task(cid, 'Task 1', 'Do your job')
    #t = create_task(cid, {"title": "Validate IP", "description": "Check if benign"}, org)
    print(t)

    # Flag case
    #print(flag_case(cid, "false-positive", org))

    # Search cases by tag
    #filters = Eq(field="tags", value="antivirus")
    #print(search_cases(filters, org))