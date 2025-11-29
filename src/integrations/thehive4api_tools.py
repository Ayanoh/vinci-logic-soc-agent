# thehive4api_tools.py
# Ce fichier fait le pont entre thehive_tools.py et soc_agenthive.py

from thehive_tools import (
    get_case as thehive_get_case_original,
    update_case as thehive_update_case_original,
    get_previous_hit_of_rule as thehive_get_previous_hit_original,
    get_previous_hit_of_rule_observables as thehive_get_observables_original,
    get_previous_hit_of_rule_resolution as thehive_get_resolution_original
)


def get_case(case_id: str) -> dict:
    """
    Wrapper pour adapter get_case au format attendu par soc_agenthive.py
    """
    return thehive_get_case_original(case_id, org=None)

def update_case(case_id: str, fields: dict) -> dict:
    """
    Wrapper pour adapter update_case au format attendu par soc_agenthive.py
    """
    return thehive_update_case_original(case_id, fields, org=None)

# thehive4api_tools.py
# Ce fichier fait le pont entre thehive_tools.py et soc_agenthive.py


def get_previous_cases(rule_name: str, limit: int = 10) -> list:
    """
    Wrapper pour get_previous_hit_of_rule
    """
    return thehive_get_previous_hit_original(rule_name, limit, org=None)

def get_historical_observables(rule_name: str, limit: int = 10) -> dict:
    """
    Wrapper pour get_previous_hit_of_rule_observables
    """
    return thehive_get_observables_original(rule_name, limit, org=None)

def get_resolution_analysis(rule_name: str, limit: int = 10) -> dict:
    """
    Wrapper pour get_previous_hit_of_rule_resolution
    """
    return thehive_get_resolution_original(rule_name, limit, org=None)