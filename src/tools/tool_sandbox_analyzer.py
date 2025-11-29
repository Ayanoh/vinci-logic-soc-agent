# tool_sandbox_analyzer.py
"""
Architecture modulaire pour l'analyse sandbox de fichiers
Permet de changer facilement entre différents services (Hybrid Analysis, Any.run, etc.)
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List
import logging
import requests
import time
import hashlib
from pathlib import Path

logger = logging.getLogger(__name__)


class SandboxAnalyzer(ABC):
    """
    Classe abstraite définissant l'interface pour tous les services de sandbox
    """
    
    def __init__(self, api_key: str, api_secret: Optional[str] = None):
        self.api_key = api_key
        self.api_secret = api_secret
        self.service_name = self.__class__.__name__
    
    @abstractmethod
    def check_api_status(self) -> Dict[str, Any]:
        """Vérifier le statut de l'API et le quota restant"""
        pass
    
    @abstractmethod
    def search_by_hash(self, file_hash: str) -> Dict[str, Any]:
        """Rechercher si un fichier a déjà été analysé"""
        pass
    
    @abstractmethod
    def submit_file(self, file_path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Soumettre un fichier pour analyse"""
        pass
    
    @abstractmethod
    def get_report(self, job_id: str, wait_for_completion: bool = True, timeout: int = 300) -> Dict[str, Any]:
        """Récupérer le rapport d'analyse"""
        pass
    
    @abstractmethod
    def extract_iocs_from_report(self, report: Dict[str, Any]) -> Dict[str, List[str]]:
        """Extraire les IOCs du rapport"""
        pass
    
    def analyze_file_complete(self, file_path: str, wait_for_results: bool = True) -> Dict[str, Any]:
        """
        Workflow complet d'analyse d'un fichier
        Méthode commune à tous les services
        """
        try:
            # Calculer le hash du fichier
            with open(file_path, 'rb') as f:
                file_content = f.read()
                file_hash = hashlib.sha256(file_content).hexdigest()
            
            # Vérifier si déjà analysé
            existing_analysis = self.search_by_hash(file_hash)
            if existing_analysis.get('found'):
                logger.info(f"[{self.service_name}] Found existing analysis for {file_hash}")
                return {
                    "success": True,
                    "source": "cached",
                    "file_hash": file_hash,
                    "report": existing_analysis.get('report', {}),
                    "verdict": existing_analysis.get('verdict', 'unknown'),
                    "threat_score": existing_analysis.get('threat_score', 0),
                    "malware_families": existing_analysis.get('malware_families', []),
                    "iocs_extracted": self.extract_iocs_from_report(existing_analysis.get('report', {}))
                }
            
            # Soumettre pour nouvelle analyse
            logger.info(f"[{self.service_name}] Submitting new file for analysis: {Path(file_path).name}")
            submission = self.submit_file(file_path)
            
            if not submission.get('success'):
                return {
                    "success": False,
                    "error": submission.get('error', 'Submission failed'),
                    "file_hash": file_hash
                }
            
            job_id = submission.get('job_id')
            
            # Attendre les résultats si demandé
            if wait_for_results:
                report_result = self.get_report(job_id, wait_for_completion=True)
                if report_result.get('success'):
                    report = report_result.get('report', {})
                    return {
                        "success": True,
                        "source": "new_analysis",
                        "file_hash": file_hash,
                        "job_id": job_id,
                        "report": report,
                        "verdict": self._extract_verdict(report),
                        "threat_score": self._extract_threat_score(report),
                        "malware_families": self._extract_malware_families(report),
                        "iocs_extracted": self.extract_iocs_from_report(report)
                    }
            else:
                return {
                    "success": True,
                    "source": "pending",
                    "file_hash": file_hash,
                    "job_id": job_id,
                    "message": "Analysis submitted, results pending"
                }
                
        except Exception as e:
            logger.error(f"[{self.service_name}] Error in analyze_file_complete: {str(e)}")
            return {
                "success": False,
                "error": str(e),
                "file_hash": file_hash if 'file_hash' in locals() else None
            }
    
    @abstractmethod
    def _extract_verdict(self, report: Dict[str, Any]) -> str:
        """Extraire le verdict du rapport (spécifique à chaque service)"""
        pass
    
    @abstractmethod
    def _extract_threat_score(self, report: Dict[str, Any]) -> int:
        """Extraire le score de menace du rapport (spécifique à chaque service)"""
        pass
    
    @abstractmethod
    def _extract_malware_families(self, report: Dict[str, Any]) -> List[str]:
        """Extraire les familles de malware détectées (spécifique à chaque service)"""
        pass


class HybridAnalysisSandbox(SandboxAnalyzer):
    """
    Implémentation pour Hybrid Analysis
    """
    
    def __init__(self, api_key: str, api_secret: Optional[str] = None):
        super().__init__(api_key, api_secret)
        self.base_url = "https://hybrid-analysis.com/api/v2"
        self.headers = {
            'api-key': self.api_key,
            'accept': 'application/json',
            'User-Agent': 'SOC-Agent'
        }
        if api_secret:
            self.headers['api-secret'] = api_secret
    
    def check_api_status(self) -> Dict[str, Any]:
        """Vérifier le quota API Hybrid Analysis"""
        try:
            response = requests.get(
                f"{self.base_url}/key/current",
                headers=self.headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                return {
                    "success": True,
                    "quota_remaining": data.get('api_requests_left', 0),
                    "quota_total": data.get('api_requests_total', 0)
                }
            else:
                return {
                    "success": False,
                    "error": f"API status check failed: {response.status_code}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def search_by_hash(self, file_hash: str) -> Dict[str, Any]:
        """Rechercher un hash dans Hybrid Analysis"""
        try:
            # Utiliser multipart/form-data qui fonctionne
            files = {'dummy': ('', '')}  # Force multipart
            data = {'hash': file_hash}
            
            response = requests.post(
                f"{self.base_url}/search/hash",
                headers=self.headers,
                data=data,
                files=files,
                timeout=30
            )
            if response.status_code == 200:
                results = response.json()
                if results:
                    # Prendre le rapport le plus récent
                    latest_report = results[0]
                    return {
                        "found": True,
                        "report": latest_report,
                        "verdict": latest_report.get('verdict', 'unknown'),
                        "threat_score": latest_report.get('threat_score', 0),
                        "malware_families": self._parse_malware_families(latest_report)
                    }
            
            return {"found": False}
            
        except Exception as e:
            logger.error(f"Error searching hash in Hybrid Analysis: {str(e)}")
            return {"found": False, "error": str(e)}
    
    def submit_file(self, file_path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Soumettre un fichier à Hybrid Analysis"""
        try:
            # Options par défaut
            data = {
                'environment_id': options.get('environment_id', '100') if options else '100',  # Windows 7 32-bit
                'allow_community_access': 'true',
                'no_share_third_party': 'true'
            }
            
            with open(file_path, 'rb') as f:
                files = {'file': (Path(file_path).name, f)}
                response = requests.post(
                    f"{self.base_url}/submit/file",
                    headers=self.headers,
                    data=data,
                    files=files,
                    timeout=60
                )
            
            if response.status_code == 201:
                result = response.json()
                return {
                    "success": True,
                    "job_id": result.get('job_id'),
                    "sha256": result.get('sha256')
                }
            else:
                return {
                    "success": False,
                    "error": f"Submission failed: {response.status_code} - {response.text}"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def get_report(self, job_id: str, wait_for_completion: bool = True, timeout: int = 300) -> Dict[str, Any]:
        """Récupérer le rapport d'analyse de Hybrid Analysis"""
        try:
            start_time = time.time()
            
            while True:
                response = requests.get(
                    f"{self.base_url}/report/{job_id}/state",
                    headers=self.headers,
                    timeout=30
                )
                
                if response.status_code == 200:
                    state = response.json()
                    
                    if state.get('state') == 'SUCCESS':
                        # Récupérer le rapport complet
                        report_response = requests.get(
                            f"{self.base_url}/report/{job_id}/summary",
                            headers=self.headers,
                            timeout=30
                        )
                        
                        if report_response.status_code == 200:
                            return {
                                "success": True,
                                "report": report_response.json()
                            }
                    
                    elif state.get('state') == 'ERROR':
                        return {
                            "success": False,
                            "error": "Analysis failed"
                        }
                    
                    elif not wait_for_completion:
                        return {
                            "success": False,
                            "pending": True,
                            "state": state.get('state')
                        }
                
                # Vérifier le timeout
                if time.time() - start_time > timeout:
                    return {
                        "success": False,
                        "error": "Analysis timeout"
                    }
                
                # Attendre avant de réessayer
                time.sleep(10)
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def extract_iocs_from_report(self, report: Dict[str, Any]) -> Dict[str, List[str]]:
        """Extraire les IOCs du rapport Hybrid Analysis"""
        iocs = {
            "domains": [],
            "ips": [],
            "urls": [],
            "file_hashes": []
        }
        
        try:
            # Extraire les domaines contactés
            domains = report.get('domains', [])
            iocs['domains'] = [d for d in domains if isinstance(d, str)]
            
            # Extraire les IPs
            # Hybrid Analysis peut les avoir dans différents endroits
            network_data = report.get('network', {})
            if 'hosts' in network_data:
                iocs['ips'] = [host for host in network_data['hosts'] if self._is_valid_ip(host)]
            
            # Extraire les URLs
            if 'http_conversations' in network_data:
                for conv in network_data['http_conversations']:
                    url = conv.get('url', '')
                    if url and url.startswith('http'):
                        iocs['urls'].append(url)
            
            # Extraire les hashs de fichiers droppés
            dropped_files = report.get('dropped_files', [])
            for file in dropped_files:
                if 'sha256' in file:
                    iocs['file_hashes'].append(file['sha256'])
            
        except Exception as e:
            logger.error(f"Error extracting IOCs from Hybrid Analysis report: {str(e)}")
        
        # Dédupliquer
        for ioc_type in iocs:
            iocs[ioc_type] = list(set(iocs[ioc_type]))
        
        return iocs
    
    def _extract_verdict(self, report: Dict[str, Any]) -> str:
        """Extraire le verdict du rapport Hybrid Analysis"""
        return report.get('verdict', 'unknown').lower()
    
    def _extract_threat_score(self, report: Dict[str, Any]) -> int:
        """Extraire le score de menace (0-100)"""
        score = report.get('threat_score', 0)
        return score if score is not None else 0  # Gérer le cas None
    
    def _extract_malware_families(self, report: Dict[str, Any]) -> List[str]:
        """Extraire les familles de malware détectées"""
        return self._parse_malware_families(report)
    
    def _parse_malware_families(self, report: Dict[str, Any]) -> List[str]:
        """Parser les familles de malware depuis le rapport"""
        families = []
        vx_family = report.get('vx_family', '')
        if vx_family:
            families = [f.strip() for f in vx_family.split(',') if f.strip()]
        return families
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Vérifier si une chaîne est une IP valide"""
        import re
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(pattern, ip):
            octets = ip.split('.')
            return all(0 <= int(octet) <= 255 for octet in octets)
        return False


class AnyRunSandbox(SandboxAnalyzer):
    """
    Implémentation pour Any.run
    """
    
    def __init__(self, api_key: str, api_secret: Optional[str] = None):
        super().__init__(api_key, api_secret)
        self.base_url = "https://api.any.run/v1"
        self.headers = {
            'Authorization': f'API-Key {self.api_key}',
            'Content-Type': 'application/json'
        }
    
    def check_api_status(self) -> Dict[str, Any]:
        """Vérifier le statut de l'API Any.run"""
        try:
            response = requests.get(
                f"{self.base_url}/user",
                headers=self.headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                return {
                    "success": True,
                    "quota_remaining": data.get('limits', {}).get('api', {}).get('month_left', 0),
                    "quota_total": data.get('limits', {}).get('api', {}).get('month_limit', 0)
                }
            else:
                return {
                    "success": False,
                    "error": f"API status check failed: {response.status_code}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def search_by_hash(self, file_hash: str) -> Dict[str, Any]:
        """Rechercher un hash dans Any.run"""
        try:
            response = requests.get(
                f"{self.base_url}/analysis",
                headers=self.headers,
                params={'hash': file_hash},
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get('data'):
                    # Prendre l'analyse la plus récente
                    latest = data['data'][0]
                    return {
                        "found": True,
                        "report": latest,
                        "verdict": self._map_anyrun_verdict(latest.get('verdict')),
                        "threat_score": latest.get('scores', {}).get('specs', {}).get('score', 0),
                        "malware_families": latest.get('tags', [])
                    }
            
            return {"found": False}
            
        except Exception as e:
            logger.error(f"Error searching hash in Any.run: {str(e)}")
            return {"found": False, "error": str(e)}
    
    def submit_file(self, file_path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Soumettre un fichier à Any.run"""
        try:
            # Préparer les données
            with open(file_path, 'rb') as f:
                file_content = f.read()
            
            files = {
                'file': (Path(file_path).name, file_content)
            }
            
            data = {
                'env_type': options.get('env_type', 'windows') if options else 'windows',
                'env_bitness': options.get('env_bitness', 64) if options else 64,
                'env_version': options.get('env_version', '10') if options else '10',
                'opt_privacy': 'owner'  # Garder l'analyse privée
            }
            
            response = requests.post(
                f"{self.base_url}/analysis",
                headers=self.headers,
                files=files,
                data=data,
                timeout=60
            )
            
            if response.status_code == 200:
                result = response.json()
                return {
                    "success": True,
                    "job_id": result['data']['task']['uuid'],
                    "sha256": result['data']['task']['file']['hash']['sha256']
                }
            else:
                return {
                    "success": False,
                    "error": f"Submission failed: {response.status_code}"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def get_report(self, job_id: str, wait_for_completion: bool = True, timeout: int = 300) -> Dict[str, Any]:
        """Récupérer le rapport d'analyse Any.run"""
        try:
            start_time = time.time()
            
            while True:
                response = requests.get(
                    f"{self.base_url}/analysis/{job_id}",
                    headers=self.headers,
                    timeout=30
                )
                
                if response.status_code == 200:
                    data = response.json()
                    status = data['data']['status']
                    
                    if status == 'done':
                        return {
                            "success": True,
                            "report": data['data']
                        }
                    elif status == 'failed':
                        return {
                            "success": False,
                            "error": "Analysis failed"
                        }
                    elif not wait_for_completion:
                        return {
                            "success": False,
                            "pending": True,
                            "state": status
                        }
                
                if time.time() - start_time > timeout:
                    return {
                        "success": False,
                        "error": "Analysis timeout"
                    }
                
                time.sleep(10)
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def extract_iocs_from_report(self, report: Dict[str, Any]) -> Dict[str, List[str]]:
        """Extraire les IOCs du rapport Any.run"""
        iocs = {
            "domains": [],
            "ips": [],
            "urls": [],
            "file_hashes": []
        }
        
        try:
            # Network connections
            network = report.get('network', {})
            
            # Domaines
            dns_requests = network.get('dns', [])
            for dns in dns_requests:
                domain = dns.get('domain')
                if domain:
                    iocs['domains'].append(domain)
            
            # IPs
            connections = network.get('connections', [])
            for conn in connections:
                dst_ip = conn.get('dst_ip')
                if dst_ip and self._is_valid_ip(dst_ip):
                    iocs['ips'].append(dst_ip)
            
            # URLs
            http_requests = network.get('http', [])
            for req in http_requests:
                url = req.get('url')
                if url:
                    iocs['urls'].append(url)
            
            # Fichiers droppés
            dropped = report.get('dropped_files', [])
            for file in dropped:
                sha256 = file.get('sha256')
                if sha256:
                    iocs['file_hashes'].append(sha256)
                    
        except Exception as e:
            logger.error(f"Error extracting IOCs from Any.run report: {str(e)}")
        
        # Dédupliquer
        for ioc_type in iocs:
            iocs[ioc_type] = list(set(iocs[ioc_type]))
        
        return iocs
    
    def _extract_verdict(self, report: Dict[str, Any]) -> str:
        """Extraire le verdict du rapport Any.run"""
        return self._map_anyrun_verdict(report.get('verdict'))
    
    def _extract_threat_score(self, report: Dict[str, Any]) -> int:
        """Extraire le score de menace"""
        return report.get('scores', {}).get('specs', {}).get('score', 0)
    
    def _extract_malware_families(self, report: Dict[str, Any]) -> List[str]:
        """Extraire les familles de malware"""
        return report.get('tags', [])
    
    def _map_anyrun_verdict(self, verdict: Optional[str]) -> str:
        """Mapper le verdict Any.run vers un format standard"""
        if not verdict:
            return 'unknown'
        
        verdict_map = {
            'malicious': 'malicious',
            'suspicious': 'suspicious',
            'no threats detected': 'clean',
            'not detected': 'clean'
        }
        
        return verdict_map.get(verdict.lower(), 'unknown')
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Vérifier si une chaîne est une IP valide"""
        import re
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(pattern, ip):
            octets = ip.split('.')
            return all(0 <= int(octet) <= 255 for octet in octets)
        return False


class SandboxFactory:
    """
    Factory pour créer le bon analyzer selon la configuration
    """
    
    _analyzers = {
        'hybrid_analysis': HybridAnalysisSandbox,
        'anyrun': AnyRunSandbox,
        # Ajouter d'autres services ici
    }
    
    @classmethod
    def create_analyzer(cls, service: str, api_key: str, api_secret: Optional[str] = None) -> Optional[SandboxAnalyzer]:
        """
        Créer une instance du bon analyzer
        
        Args:
            service: Nom du service ('hybrid_analysis', 'anyrun', etc.)
            api_key: Clé API du service
            api_secret: Secret API si nécessaire
            
        Returns:
            Instance de SandboxAnalyzer ou None si service non supporté
        """
        analyzer_class = cls._analyzers.get(service.lower())
        
        if not analyzer_class:
            logger.error(f"Unsupported sandbox service: {service}")
            logger.info(f"Supported services: {list(cls._analyzers.keys())}")
            return None
        
        try:
            return analyzer_class(api_key, api_secret)
        except Exception as e:
            logger.error(f"Error creating {service} analyzer: {str(e)}")
            return None
    
    @classmethod
    def list_supported_services(cls) -> List[str]:
        """Lister les services supportés"""
        return list(cls._analyzers.keys())


# Fonction helper pour une utilisation simple
def analyze_file_with_sandbox(
    file_path: str,
    service: str = 'hybrid_analysis',
    api_key: Optional[str] = None,
    api_secret: Optional[str] = None,
    wait_for_results: bool = True
) -> Dict[str, Any]:
    """
    Fonction helper pour analyser un fichier avec le service configuré
    
    Args:
        file_path: Chemin du fichier à analyser
        service: Service à utiliser (défaut: hybrid_analysis)
        api_key: Clé API (si None, lira depuis config)
        api_secret: Secret API si nécessaire
        wait_for_results: Attendre les résultats complets
        
    Returns:
        Résultats de l'analyse
    """
    # Si pas d'API key fournie, essayer de la lire depuis config
    if not api_key:
        from config import HYBRID_ANALYSIS_API_KEY, ANYRUN_API_KEY
        
        if service == 'hybrid_analysis':
            api_key = HYBRID_ANALYSIS_API_KEY
        elif service == 'anyrun':
            api_key = ANYRUN_API_KEY
    
    if not api_key:
        return {
            "success": False,
            "error": f"No API key configured for {service}"
        }
    
    # Créer l'analyzer
    analyzer = SandboxFactory.create_analyzer(service, api_key, api_secret)
    
    if not analyzer:
        return {
            "success": False,
            "error": f"Failed to create analyzer for {service}"
        }
    
    # Analyser le fichier
    return analyzer.analyze_file_complete(file_path, wait_for_results)