#!/usr/bin/env python3
"""
Module d'anonymisation intelligente pour SOC Agent
PrÃ©serve les IOCs externes pour vÃ©rification tout en anonymisant les donnÃ©es sensibles
"""

import json
import re
import uuid
import ipaddress
import asyncio
from typing import Dict, Tuple, Any, List, Optional
from datetime import datetime
from groq import Groq
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.columns import Columns
import logging

logger = logging.getLogger(__name__)

class AnonymizationTracker:
    """
    Callback handler pour suivre l'anonymisation en temps rÃ©el
    """
    def __init__(self):
        self.console = Console()
        self.transformations = []
        
    def on_start(self):
        self.console.print("\n[bold cyan]ðŸ”’ DÃ©but Anonymisation Intelligente[/bold cyan]")
        
    def on_end(self):
        self.console.print("[bold green]âœ… Anonymisation TerminÃ©e[/bold green]\n")

class GroqAnonymizer:
    """
    Anonymiseur intelligent qui prÃ©serve les IOCs pour vÃ©rification sÃ©curitÃ©
    """
    
    def __init__(self, api_key: str, enable_tracking: bool = True):
        """
        Initialize the smart anonymizer
        
        Args:
            api_key: Groq API key
            enable_tracking: Enable visual tracking of transformations
        """
        self.client = Groq(api_key=api_key)
        # Utiliser un modÃ¨le qui fonctionne bien
        self.model = "gemma2-9b-it"  # ChangÃ© de qwen/qwen3-32b
        self.enable_tracking = enable_tracking
        self.console = Console()
        self.mappings = {}
        self.tracker = AnonymizationTracker() if enable_tracking else None
        
        # Configuration de ce qu'on anonymise
        self.anonymization_config = {
            "usernames": True,           # jean.dupont â†’ USER_001
            "hostnames": True,           # host_8291 â†’ HOST_001
            "file_paths": True,          # C:\Users\jean â†’ PATH_001
            "internal_ips": True,        # 192.168.x.x â†’ IP_INTERNAL_001
            "organizational_data": True, # Company names, internal domains
            
            # NE PAS ANONYMISER (pour vÃ©rification sÃ©curitÃ©)
            "external_ips": False,       # GARDER : 175.27.241.169
            "domains": False,            # GARDER : malicious.com
            "file_hashes": False,        # GARDER : SHA256, MD5
            "urls": False,               # GARDER : http://badsite.com
            "ports": False,              # GARDER : 443, 8080
            "malware_names": False,      # GARDER : BatTamper, Emotet
            "cve_numbers": False,        # GARDER : CVE-2024-1234
        }
        
        # Counters pour gÃ©nÃ©ration de tokens
        self.counters = {
            "user": 0,
            "host": 0,
            "ip": 0,
            "path": 0,
            "org": 0
        }
    
    async def anonymize_alert(self, alert_data: dict, preserve_iocs: bool = True) -> Tuple[dict, str, dict]:
        """
        Anonymise une alerte intelligemment
        
        Args:
            alert_data: Dictionnaire contenant l'alerte
            preserve_iocs: Si True, prÃ©serve les IOCs externes pour vÃ©rification
            
        Returns:
            Tuple (alerte_anonymisÃ©e, session_id, mappings)
        """
        
        # Start tracking
        if self.enable_tracking and self.tracker:
            self.tracker.on_start()
        
        # Convertir en string si nÃ©cessaire
        if isinstance(alert_data, dict):
            alert_text = alert_data.get("alert", str(alert_data))
        else:
            alert_text = str(alert_data)
        
        # Affichage AVANT
        if self.enable_tracking:
            self._display_original(alert_text)
        
        # Extraction des entitÃ©s via Groq (sans fallback)
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console,
            transient=True
        ) as progress:
            task = progress.add_task("[yellow]ðŸ” Extraction des entitÃ©s via IA...", total=None)
            entities = await self._extract_entities_smart(alert_text)
            progress.update(task, completed=True)
        
        # Classification des entitÃ©s
        classified = self._classify_entities(entities)
        
        # Affichage de la classification
        if self.enable_tracking:
            self._display_classification(classified)
        
        # GÃ©nÃ©ration des mappings
        mappings = self._generate_selective_mappings(classified)
        
        # Application des mappings
        anonymized_text = self._apply_selective_mappings(alert_text, mappings, preserve_iocs)
        
        # Affichage APRÃˆS
        if self.enable_tracking:
            self._display_anonymized(anonymized_text)
            self._display_mappings_table(mappings)
            self._display_preservation_summary(classified)
        
        # GÃ©nÃ©ration session_id
        session_id = str(uuid.uuid4())
        
        # Stockage des mappings
        self.mappings[session_id] = {
            "mappings": mappings,
            "timestamp": datetime.now().isoformat(),
            "preserve_iocs": preserve_iocs,
            "classified_entities": classified
        }
        
        # Fin du tracking
        if self.enable_tracking and self.tracker:
            self.tracker.on_end()
        
        # Retourner le rÃ©sultat
        if isinstance(alert_data, dict):
            result = alert_data.copy()
            result["alert"] = anonymized_text
        else:
            result = {"alert": anonymized_text}
            
        return result, session_id, mappings
    
    async def _extract_entities_smart(self, alert_text: str) -> dict:
        """
        Utilise Groq/Llama pour extraire intelligemment les entitÃ©s
        Version optimisÃ©e sans Ã©mojis et avec meilleur modÃ¨le
        """
        
        # PROMPT SANS Ã‰MOJIS pour Ã©viter les problÃ¨mes d'encodage
        prompt = f"""You are a cybersecurity expert. Extract and classify information from a security alert.

CLASSIFICATION RULES:

INTERNAL IPs (put in "internal_ips"):
- IPs starting with: 192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.x.x.x

EXTERNAL IPs (put in "external_ips"):
- All other IPs (like 8.8.8.8, 185.220.101.45)

MALICIOUS DOMAINS (put in "domains"):
- Domains ending with: .tk, .ml, .ga, .cf
- Domains containing: malware, c2, phishing, evil

INTERNAL DOMAINS (put in "internal_domains"):
- Domains containing: company, corp, internal, local
- Domains ending with: .local, .internal

FILE PATHS (put in "file_paths"):
- Full file paths like C:\\Users\\username\\file.txt
- Keep the ENTIRE path as ONE string

USERNAMES (put in "usernames"):
- User account names (john.smith, admin)
- Extract username from paths after \\Users\\ or /Users/
- DO NOT include: Cache, Device, Edge, Microsoft, Windows, Users, Data, AppData

ALERT TO ANALYZE:
{alert_text}

Respond with ONLY valid JSON, no additional text:
{{
    "internal_ips": [],
    "external_ips": [],
    "hostnames": [],
    "usernames": [],
    "file_paths": [],
    "file_hashes": [],
    "domains": [],
    "urls": [],
    "malware_names": [],
    "ports": [],
    "email_addresses": [],
    "internal_domains": []
}}"""
        
        try:
            messages = [
                {
                    "role": "system", 
                    "content": "You are an entity extraction expert. Respond only with valid JSON."
                },
                {
                    "role": "user", 
                    "content": prompt
                }
            ]

            response = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=0.1,
                max_tokens=2000
            )
            
            content = response.choices[0].message.content.strip()
            
            # Nettoyer le rÃ©sultat (enlever les balises think si prÃ©sentes)
            if "<think>" in content:
                content = content.split("</think>")[-1].strip()
            
            # Nettoyer les balises markdown
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]
            
            # Trouver le JSON
            if not content.startswith("{"):
                start = content.find("{")
                if start != -1:
                    content = content[start:]
            
            if not content.endswith("}"):
                end = content.rfind("}")
                if end != -1:
                    content = content[:end+1]
            
            try:
                entities = json.loads(content)
                
                # POST-TRAITEMENT : Nettoyer les fausses dÃ©tections
                entities = self._clean_extracted_entities(entities)
                
                # Validation
                return self._validate_entities(entities)
                
            except json.JSONDecodeError as e:
                logger.error(f"Erreur parsing JSON: {e}")
                logger.debug(f"Contenu reÃ§u: {content[:500]}")
                # Retourner une structure vide plutÃ´t que de crasher
                return self._get_empty_entities()
            
        except Exception as e:
            logger.error(f"Erreur extraction IA: {str(e)}")
            # Retourner une structure vide plutÃ´t que de crasher
            return self._get_empty_entities()
    
    def _clean_extracted_entities(self, entities: dict) -> dict:
        """
        Nettoie les entitÃ©s extraites pour enlever les faux positifs
        """
        # Liste des mots systÃ¨me Ã  NE PAS considÃ©rer comme usernames
        system_words = {
            'Users', 'User', 'AppData', 'Local', 'Microsoft', 'Windows',
            'Cache', 'Cache_Data', 'Device', 'Edge', 'Profile', 'Data',
            'HarddiskVolumeShadowCopy', 'HarddiskVolumeShadowCopy7',
            'Temp', 'Program Files', 'System32', 'Documents', 'Downloads',
            'Desktop', 'Public', 'Default', 'All Users', 'CurrentVersion',
            'Software', 'Run', 'Registry', 'HKLM', 'HKCU', 'ProgramData',
            'Roaming', 'SystemUpdate', 'WinUpdate', 'Updater'
        }
        
        # Nettoyer les usernames
        if "usernames" in entities:
            cleaned_usernames = []
            for username in entities["usernames"]:
                # VÃ©rifier que ce n'est pas un mot systÃ¨me
                if username not in system_words and not username.startswith("HarddiskVolumeShadowCopy"):
                    # VÃ©rifier que ce n'est pas juste un nombre ou trop court
                    if not username.isdigit() and len(username) > 1:
                        # VÃ©rifier que ce n'est pas un nom de fichier
                        if not any(username.endswith(ext) for ext in ['.exe', '.dll', '.txt', '.log', '.tmp']):
                            cleaned_usernames.append(username)
            
            entities["usernames"] = cleaned_usernames
        
        # Nettoyer les hostnames
        if "hostnames" in entities:
            cleaned_hostnames = []
            for hostname in entities["hostnames"]:
                # Enlever les domaines qui sont en fait des hostnames
                if not any(hostname.endswith(tld) for tld in ['.com', '.tk', '.ml', '.ga', '.cf']):
                    if len(hostname) > 2 and not hostname.isdigit():
                        cleaned_hostnames.append(hostname)
            
            entities["hostnames"] = cleaned_hostnames
        
        return entities
    
    def _get_empty_entities(self) -> dict:
        """
        Retourne une structure d'entitÃ©s vide
        """
        return {
            "internal_ips": [],
            "external_ips": [],
            "hostnames": [],
            "usernames": [],
            "file_paths": [],
            "file_hashes": [],
            "domains": [],
            "urls": [],
            "malware_names": [],
            "ports": [],
            "email_addresses": [],
            "internal_domains": []
        }
        
    def _validate_entities(self, entities: dict) -> dict:
        """
        Valide et nettoie les entitÃ©s extraites
        """
        validated = self._get_empty_entities()
        
        # Validation et reclassification des IPs
        for ip in entities.get("internal_ips", []) + entities.get("external_ips", []):
            try:
                # GÃ©rer les ranges CIDR
                if '/' in ip:
                    network = ipaddress.ip_network(ip, strict=False)
                    if network.is_private:
                        validated["internal_ips"].append(ip)
                    else:
                        validated["external_ips"].append(ip)
                else:
                    # IP simple
                    if self._is_internal_ip(ip):
                        validated["internal_ips"].append(ip)
                    else:
                        validated["external_ips"].append(ip)
            except:
                pass
        
        # Validation des domaines
        for domain in entities.get("domains", []):
            # VÃ©rifier que c'est bien un domaine
            if '.' in domain and len(domain) > 3:
                validated["domains"].append(domain)
        
        # Validation des domaines internes
        for domain in entities.get("internal_domains", []):
            if '.' in domain or domain.upper() in ['WORKGROUP', 'NT AUTHORITY']:
                validated["internal_domains"].append(domain)
        
        # Copie directe des autres champs avec validation basique
        for key in ["hostnames", "usernames", "file_paths", "file_hashes", 
                   "urls", "malware_names", "ports", "email_addresses"]:
            items = entities.get(key, [])
            if items:
                # Enlever les doublons et les valeurs vides
                validated[key] = list(set(item for item in items if item and str(item).strip()))
        
        return validated
    
    def _is_internal_ip(self, ip: str) -> bool:
        """
        VÃ©rifie si une IP est interne (RFC1918)
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except:
            return False
        
    def _is_internal_domain(self, domain: str) -> bool:
        """
        VÃ©rifie si un domaine est interne Ã  l'entreprise
        """
        # Domaines AD Windows toujours internes
        if domain.upper() in ['INTERNAL', 'LOCAL', 'WORKGROUP', 'NT AUTHORITY', 'BUILTIN']:
            return True
        
        # TLDs suspects = EXTERNES (malicieux)
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.cc', '.pw', '.top', '.click', 
                        '.download', '.zip', '.loan', '.racing', '.win']
        domain_lower = domain.lower()
        for tld in suspicious_tlds:
            if domain_lower.endswith(tld):
                return False  # C'est un domaine suspect, NE PAS anonymiser
        
        # Patterns de domaines malicieux typiques
        malicious_patterns = ['malware', 'c2', 'command', 'control', 'payload', 
                            'exploit', 'backdoor', 'trojan', 'botnet', 'phishing']
        for pattern in malicious_patterns:
            if pattern in domain_lower:
                return False  # Domaine malicieux, NE PAS anonymiser
        
        # Domaines internes typiques et patterns d'entreprise
        internal_patterns = [
            'acorp', 'bcorp', 'company', 'internal', 'local', 
            'corp', 'enterprise', 'intranet', 'lan', 'priv',
            'mycompany', 'ourcompany', 'contoso'
        ]
        
        # Domaines publics connus Ã  NE PAS anonymiser
        public_domains = [
            'gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com',
            'microsoft.com', 'google.com', 'github.com', 'security.microsoft.com'
        ]
        
        # Si c'est un domaine public connu, ne pas anonymiser
        if domain_lower in public_domains:
            return False
        
        # Si le domaine EST exactement un pattern d'entreprise
        domain_base = domain_lower.split('.')[0]
        if domain_base in internal_patterns:
            return True
        
        # Si contient un pattern interne, anonymiser
        for pattern in internal_patterns:
            if pattern in domain_lower:
                return True
        
        # Si .local, .lan, .internal, c'est interne
        if domain_lower.endswith(('.local', '.lan', '.internal')):
            return True
        
        # Pour les .com, .org, etc - vÃ©rifier plus en dÃ©tail
        if domain_lower.endswith(('.com', '.org', '.net', '.edu', '.gov', '.fr', '.uk', '.de')):
            parts = domain_lower.split('.')
            if len(parts) >= 2:
                # Si contient company/corp = interne
                for part in parts[:-1]:
                    if any(pattern in part for pattern in internal_patterns):
                        return True
            return False  # Domaine externe par dÃ©faut pour TLD communs
        
        return True  # Par dÃ©faut, anonymiser si incertain
    
    def _classify_entities(self, entities: dict) -> dict:
        """
        Classifie les entitÃ©s en 'Ã  anonymiser' vs 'Ã  prÃ©server'
        """
        # Liste d'outils lÃ©gitimes Ã  NE PAS classer comme malware
        LEGITIMATE_TOOLS = {
            'ADExplorer', 'ADExplorer64', 'ADExplorer64.exe',
            'PsExec', 'PsExec64', 'Process Explorer', 'ProcessExplorer',
            'Sysinternals', 'Mimikatz', 'BloodHound', 'SharpHound',
            'Nmap', 'Wireshark', 'Metasploit', 'Rubeus',
            'PowerView', 'PowerUp', 'Seatbelt', 'Certify'
        }
        
        # Filtrer les malwares pour exclure les outils lÃ©gitimes
        malware_to_preserve = []
        for malware in entities.get("malware_names", []):
            # VÃ©rifier si c'est un outil lÃ©gitime
            malware_base = malware.replace('.exe', '').replace('64', '').replace('32', '')
            if malware not in LEGITIMATE_TOOLS and malware_base not in LEGITIMATE_TOOLS:
                malware_to_preserve.append(malware)
            else:
                logger.info(f"Outil lÃ©gitime dÃ©tectÃ© (non classÃ© comme malware): {malware}")
        
        # Filtrer les domaines internes
        domains_to_anonymize = []
        domains_to_preserve = []
        
        for domain in entities.get("domains", []):
            if self._is_internal_domain(domain):
                domains_to_anonymize.append(domain)
                logger.debug(f"Domaine interne Ã  anonymiser: {domain}")
            else:
                domains_to_preserve.append(domain)
                logger.debug(f"Domaine externe Ã  prÃ©server: {domain}")
        
        # Ajouter les domaines internes explicites
        for domain in entities.get("internal_domains", []):
            if domain not in domains_to_anonymize:
                domains_to_anonymize.append(domain)
        
        classified = {
            "to_anonymize": {
                "usernames": entities.get("usernames", []),
                "hostnames": entities.get("hostnames", []),
                "internal_ips": entities.get("internal_ips", []),
                "file_paths": entities.get("file_paths", []),
                "email_addresses": entities.get("email_addresses", []),
                "internal_domains": domains_to_anonymize
            },
            "to_preserve": {
                "external_ips": entities.get("external_ips", []),
                "domains": domains_to_preserve,
                "file_hashes": entities.get("file_hashes", []),
                "urls": entities.get("urls", []),
                "malware_names": malware_to_preserve,
                "ports": entities.get("ports", [])
            }
        }
        
        return classified
    
    def _generate_selective_mappings(self, classified: dict) -> dict:
        """
        GÃ©nÃ¨re les mappings uniquement pour les Ã©lÃ©ments Ã  anonymiser
        """
        mappings = {}
        
        # CrÃ©er un mapping username->token d'abord
        username_to_token = {}
        
        # Mappings pour les usernames
        for username in classified["to_anonymize"]["usernames"]:
            self.counters["user"] += 1
            token = f"USER_{self.counters['user']:03d}"
            mappings[username] = token
            username_to_token[username] = token
        
        # Mappings pour les emails - RÃ‰UTILISER le token si username existe
        for email in classified["to_anonymize"]["email_addresses"]:
            if "@" in email:
                local, domain = email.split("@", 1)
                
                # VÃ©rifier si on a dÃ©jÃ  un token pour ce username
                if local in username_to_token:
                    user_token = username_to_token[local]
                else:
                    self.counters["user"] += 1
                    user_token = f"USER_{self.counters['user']:03d}"
                
                # Anonymiser aussi le domaine si interne
                if self._is_internal_domain(domain):
                    self.counters["org"] += 1
                    domain_token = f"DOMAIN_{self.counters['org']:03d}"
                    mappings[email] = f"{user_token}@{domain_token}"
                    # Mapper aussi le domaine seul s'il n'existe pas
                    if domain not in mappings:
                        mappings[domain] = domain_token
                else:
                    # Domaine externe (comme gmail.com) - on peut le garder
                    mappings[email] = f"{user_token}@{domain}"
        
        # Mappings pour les domaines internes
        for domain in classified["to_anonymize"].get("internal_domains", []):
            if domain not in mappings:  # Ã‰viter les doublons
                self.counters["org"] += 1
                mappings[domain] = f"DOMAIN_{self.counters['org']:03d}"
        
        # Mappings pour hostnames
        for hostname in classified["to_anonymize"]["hostnames"]:
            self.counters["host"] += 1
            mappings[hostname] = f"HOST_{self.counters['host']:03d}"
        
        # Mappings pour IPs internes
        for ip in classified["to_anonymize"]["internal_ips"]:
            self.counters["ip"] += 1
            mappings[ip] = f"IP_INTERNAL_{self.counters['ip']:03d}"
        
        # Mappings pour les chemins de fichiers
        for path in classified["to_anonymize"]["file_paths"]:
            self.counters["path"] += 1
            extension = ""
            if "." in path:
                extension = path[path.rfind("."):]
            mappings[path] = f"PATH_{self.counters['path']:03d}{extension}"
        
        return mappings
    
    def _apply_selective_mappings(self, text: str, mappings: dict, preserve_iocs: bool) -> str:
        """
        Applique les mappings de maniÃ¨re sÃ©lective
        """
        result = text
        
        # Trier par longueur dÃ©croissante pour Ã©viter les remplacements partiels
        sorted_mappings = sorted(mappings.items(), key=lambda x: len(x[0]), reverse=True)
        
        for original, token in sorted_mappings:
            # Utiliser des limites de mots pour Ã©viter les remplacements partiels
            # Ã‰chapper les caractÃ¨res spÃ©ciaux pour regex
            escaped = re.escape(original)
            
            # Patterns pour diffÃ©rents contextes
            patterns = [
                rf'\b{escaped}\b',  # Mot complet
                rf'"{escaped}"',     # Entre guillemets
                rf"'{escaped}'",     # Entre apostrophes  
                rf'\\{escaped}',     # AprÃ¨s backslash (pour les usernames Windows)
                rf'/{escaped}',      # AprÃ¨s slash (pour les paths Unix)
            ]
            
            for pattern in patterns:
                result = re.sub(pattern, 
                              lambda m: token if preserve_iocs else m.group(0), 
                              result, 
                              flags=re.IGNORECASE)
        
        return result
    
    def deanonymize_response(self, response: str, session_id: str) -> str:
        """
        Inverse les transformations pour retrouver les donnÃ©es originales
        """
        if session_id not in self.mappings:
            raise ValueError(f"Session {session_id} not found")
        
        session_data = self.mappings[session_id]
        mappings = session_data["mappings"]
        result = response
        
        if self.enable_tracking:
            self.console.print("\n[bold cyan]ðŸ”„ DÃ©but DÃ©-anonymisation[/bold cyan]")
            changes = []
        
        # Inverser chaque mapping
        # Trier par longueur du token dÃ©croissante
        sorted_mappings = sorted(mappings.items(), 
                                key=lambda x: len(x[1]), 
                                reverse=True)
        
        for original, token in sorted_mappings:
            if token in result:
                # Remplacer le token par l'original
                result = result.replace(token, original)
                if self.enable_tracking:
                    changes.append((token, original))
        
        if self.enable_tracking:
            self._display_deanonymization(changes)
            self.console.print("[bold green]âœ… DÃ©-anonymisation TerminÃ©e[/bold green]")
        
        return result
    
    # ============= MÃ©thodes d'affichage =============
    
    def _display_original(self, alert_text: str):
        """Affiche l'alerte originale"""
        # Tronquer si trop long
        display_text = alert_text[:1000] + "..." if len(alert_text) > 1000 else alert_text
        
        self.console.print(Panel.fit(
            display_text,
            title="[bold red]ðŸ“„ ALERTE ORIGINALE (Non AnonymisÃ©e)[/bold red]",
            border_style="red"
        ))
    
    def _display_anonymized(self, anonymized: str):
        """Affiche l'alerte anonymisÃ©e"""
        display_text = anonymized[:1000] + "..." if len(anonymized) > 1000 else anonymized
        
        self.console.print(Panel.fit(
            display_text,
            title="[bold green]ðŸ”’ ALERTE ANONYMISÃ‰E (IOCs PrÃ©servÃ©s)[/bold green]",
            border_style="green"
        ))
    
    def _display_classification(self, classified: dict):
        """Affiche la classification des entitÃ©s"""
        table = Table(title="ðŸ“Š Classification des EntitÃ©s", show_header=True)
        table.add_column("CatÃ©gorie", style="cyan", width=20)
        table.add_column("Action", style="yellow", width=15)
        table.add_column("Nombre", style="green", width=10)
        table.add_column("Exemples", style="white", width=50)
        
        # EntitÃ©s Ã  anonymiser
        for key, values in classified["to_anonymize"].items():
            if values:
                # Formatter le nom de la catÃ©gorie
                if key == "internal_domains":
                    category_name = "Internal Domains"
                else:
                    category_name = key.replace("_", " ").title()
                
                examples = ", ".join(values[:3])
                if len(values) > 3:
                    examples += f" ... (+{len(values)-3})"
                table.add_row(
                    category_name,
                    "ðŸ”’ Anonymiser",
                    str(len(values)),
                    examples
                )
        
        # EntitÃ©s Ã  prÃ©server
        for key, values in classified["to_preserve"].items():
            if values:
                examples = ", ".join(str(v) for v in values[:3])
                if len(values) > 3:
                    examples += f" ... (+{len(values)-3})"
                table.add_row(
                    key.replace("_", " ").title(),
                    "âœ… PrÃ©server",
                    str(len(values)),
                    examples
                )
        
        self.console.print(table)
        
    def _display_mappings_table(self, mappings: dict):
        """Affiche le tableau des transformations"""
        if not mappings:
            return
            
        table = Table(title="ðŸ”„ Transformations AppliquÃ©es", show_header=True)
        table.add_column("Original", style="red", width=40)
        table.add_column("â†’", style="yellow", width=3)
        table.add_column("AnonymisÃ©", style="green", width=20)
        table.add_column("Type", style="cyan", width=15)
        
        for original, anonymous in list(mappings.items())[:10]:  # Limiter Ã  10 pour l'affichage
            # DÃ©terminer le type
            entity_type = "Unknown"
            if anonymous.startswith("USER_"):
                entity_type = "Username"
            elif anonymous.startswith("HOST_"):
                entity_type = "Hostname"
            elif anonymous.startswith("IP_INTERNAL_"):
                entity_type = "Internal IP"
            elif anonymous.startswith("PATH_"):
                entity_type = "File Path"
            elif anonymous.startswith("DOMAIN_"):
                entity_type = "Domain"
            
            # Tronquer si trop long
            display_original = original[:37] + "..." if len(original) > 40 else original
            
            table.add_row(display_original, "â†’", anonymous, entity_type)
        
        if len(mappings) > 10:
            table.add_row(f"... et {len(mappings)-10} autres", "â†’", "...", "...")
        
        self.console.print(table)
    
    def _display_preservation_summary(self, classified: dict):
        """Affiche un rÃ©sumÃ© de ce qui a Ã©tÃ© prÃ©servÃ©"""
        
        # Compter les Ã©lÃ©ments
        total_anonymized = sum(len(v) for v in classified["to_anonymize"].values())
        total_preserved = sum(len(v) for v in classified["to_preserve"].values())
        
        # CrÃ©er le panneau de rÃ©sumÃ©
        summary_text = f"""
[bold green]âœ… IOCs PrÃ©servÃ©s pour VÃ©rification:[/bold green]
  â€¢ IPs Externes Malicieuses: {len(classified['to_preserve']['external_ips'])}
  â€¢ Domaines Suspects: {len(classified['to_preserve']['domains'])}
  â€¢ Hashes de Fichiers: {len(classified['to_preserve']['file_hashes'])}
  â€¢ URLs ComplÃ¨tes: {len(classified['to_preserve']['urls'])}
  â€¢ Noms de Malware: {len(classified['to_preserve']['malware_names'])}
  
[bold yellow]ðŸ”’ DonnÃ©es Sensibles AnonymisÃ©es:[/bold yellow]
  â€¢ Noms d'Utilisateurs: {len(classified['to_anonymize']['usernames'])}
  â€¢ Noms de Machines: {len(classified['to_anonymize']['hostnames'])}
  â€¢ IPs Internes: {len(classified['to_anonymize']['internal_ips'])}
  â€¢ Chemins de Fichiers: {len(classified['to_anonymize']['file_paths'])}

[bold blue]ðŸ“Š Statistiques:[/bold blue]
  â€¢ Total PrÃ©servÃ©: {total_preserved} entitÃ©s
  â€¢ Total AnonymisÃ©: {total_anonymized} entitÃ©s
  â€¢ Ratio Protection: {(total_anonymized/(total_anonymized+total_preserved)*100) if (total_anonymized+total_preserved) > 0 else 0:.1f}%
"""
        
        self.console.print(Panel(
            summary_text,
            title="[bold]ðŸ“‹ RÃ©sumÃ© de l'Anonymisation Intelligente[/bold]",
            border_style="blue"
        ))
    
    def _display_deanonymization(self, changes: list):
        """Affiche les changements de dÃ©-anonymisation"""
        if not changes:
            self.console.print("[yellow]Aucune transformation Ã  inverser[/yellow]")
            return
            
        self.console.print("\n[bold]Restaurations effectuÃ©es:[/bold]")
        
        # Limiter l'affichage Ã  10 changements
        for anon, orig in changes[:10]:
            self.console.print(f"  â€¢ [green]{anon}[/green] â†’ [red]{orig}[/red]")
        
        if len(changes) > 10:
            self.console.print(f"  ... et {len(changes)-10} autres restaurations")
    
    def get_session_info(self, session_id: str) -> dict:
        """
        RÃ©cupÃ¨re les informations d'une session
        """
        if session_id not in self.mappings:
            return {"error": "Session not found"}
        
        session_data = self.mappings[session_id]
        return {
            "session_id": session_id,
            "timestamp": session_data["timestamp"],
            "mappings_count": len(session_data["mappings"]),
            "preserve_iocs": session_data["preserve_iocs"],
            "entities_summary": {
                "anonymized": sum(len(v) for v in session_data["classified_entities"]["to_anonymize"].values()),
                "preserved": sum(len(v) for v in session_data["classified_entities"]["to_preserve"].values())
            }
        }
    
    def clear_old_sessions(self, hours: int = 24):
        """
        Nettoie les sessions anciennes
        """
        from datetime import datetime, timedelta
        
        cutoff = datetime.now() - timedelta(hours=hours)
        sessions_to_remove = []
        
        for session_id, data in self.mappings.items():
            session_time = datetime.fromisoformat(data["timestamp"])
            if session_time < cutoff:
                sessions_to_remove.append(session_id)
        
        for session_id in sessions_to_remove:
            del self.mappings[session_id]
        
        if self.enable_tracking:
            self.console.print(f"[yellow]NettoyÃ© {len(sessions_to_remove)} sessions anciennes[/yellow]")
        
        return len(sessions_to_remove)


# ============= Fonctions utilitaires =============

def test_anonymizer():
    """
    Fonction de test pour vÃ©rifier le module
    """
    test_alert = """
    Alert: BatTamper malware detected on host_8291
    User: jmichel
    Internal IP: 192.168.1.100
    External IP: 175.27.241.169
    File: C:\\Users\\jmichel\\malware.exe
    Hash: 21f6ec9884b335c8f761efb7a1284b89657bde41
    Domain: malicious.com
    """
    
    anonymizer = GroqAnonymizer(
        api_key="your_key_here",
        enable_tracking=True
    )
    
    # Test d'anonymisation
    import asyncio
    result, session_id, mappings = asyncio.run(
        anonymizer.anonymize_alert({"alert": test_alert})
    )
    
    print(f"\nSession ID: {session_id}")
    print(f"Mappings: {mappings}")
    
    # Test de dÃ©-anonymisation
    test_response = "USER_001 on HOST_001 with IP_INTERNAL_001"
    original = anonymizer.deanonymize_response(test_response, session_id)
    print(f"\nDÃ©-anonymisÃ©: {original}")


if __name__ == "__main__":
    # Pour tester le module directement
    test_anonymizer()