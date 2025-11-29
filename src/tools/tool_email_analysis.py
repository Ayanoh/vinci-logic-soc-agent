from bs4 import BeautifulSoup 
import email
from email import policy
from email.parser import BytesParser
from pathlib import Path
import re
import hashlib
import base64
from urllib.parse import urlparse
from typing import Dict, List, Any, Optional, Tuple
import logging
from datetime import datetime
from tool_ioc_lookup import enriched_ioc_lookup
from tool_image_analyzer_enhanced import (
    EnhancedImageAnalyzer as ImageAnalyzer,  
    generate_detailed_image_report
)
from tool_sandbox_analyzer import SandboxFactory, analyze_file_with_sandbox
# Configure logger
logger = logging.getLogger(__name__)
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

# Whitelist de domaines légitimes
LEGITIMATE_DOMAINS = {
    # Email providers
    'gmail.com', 'outlook.com', 'yahoo.com', 'protonmail.com',
    
    # Social & Tech
    'pinterest.com', 'facebook.com', 'twitter.com', 'linkedin.com',
    'github.com', 'stackoverflow.com', 'medium.com', 'substack.com',
    'huggingface.co', 'anthropic.com', 'openai.com',
    
    # Cloud & Services  
    'amazonaws.com', 'azure.com', 'googlecloud.com',
    'dropbox.com', 'box.com', 'icloud.com',
    'samsungcloud.com', 'samsung.com',
    
    # E-commerce légitimes
    'amazon.com', 'ebay.com', 'shopify.com', 'alibaba.com', 'aliexpress.com',
    'alicdn.com', 'mmstat.com', 'baba-blog.com',
    
    # Services transactionnels
    'stripe.com', 'paypal.com', 'square.com',
    'sendgrid.net', 'mailchimp.com', 'sendinblue.com'
}

# Catégories d'emails
EMAIL_CATEGORIES = {
    'transactional': ['order', 'receipt', 'invoice', 'payment', 'confirmation'],
    'notification': ['notification', 'alert', 'update', 'reminder', 'granted'],
    'marketing': ['sale', 'offer', 'discount', 'promo', 'deal', 'limited'],
    'newsletter': ['newsletter', 'digest', 'weekly', 'daily', 'edition'],
    'system': ['password', 'security', 'account', 'verify', 'suspended']
}

logger = logging.getLogger(__name__)

def analyze_headers(msg) -> Dict[str, Any]:
    """
    Analyse approfondie des en-têtes de l'email.
    
    Vérifie l'authentification (SPF, DKIM, DMARC), trace le chemin de routage,
    et détecte les anomalies dans les en-têtes.
    """
    headers_analysis = {
        "authentication": {
            "spf": "NOT_CHECKED",
            "dkim": "NOT_CHECKED", 
            "dmarc": "NOT_CHECKED"
        },
        "routing_path": [],
        "suspicious_indicators": [],
        "key_headers": {}
    }
    
    # En-têtes importants à extraire
    important_headers = [
        'From', 'To', 'Subject', 'Date', 'Message-ID',
        'Return-Path', 'Reply-To', 'X-Originating-IP',
        'Received-SPF', 'DKIM-Signature', 'Authentication-Results'
    ]
    
    for header in important_headers:
        value = msg.get(header)
        if value:
            headers_analysis["key_headers"][header] = str(value)
    
    # Analyse SPF/DKIM/DMARC
    auth_results = msg.get('Authentication-Results', '')
    if auth_results:
        if 'spf=pass' in auth_results:
            headers_analysis["authentication"]["spf"] = "PASS"
        elif 'spf=fail' in auth_results:
            headers_analysis["authentication"]["spf"] = "FAIL"
            headers_analysis["suspicious_indicators"].append("SPF authentication failed")
        
        if 'dkim=pass' in auth_results:
            headers_analysis["authentication"]["dkim"] = "PASS"
        elif 'dkim=fail' in auth_results:
            headers_analysis["authentication"]["dkim"] = "FAIL"
            headers_analysis["suspicious_indicators"].append("DKIM authentication failed")
        
        if 'dmarc=pass' in auth_results:
            headers_analysis["authentication"]["dmarc"] = "PASS"
        elif 'dmarc=fail' in auth_results:
            headers_analysis["authentication"]["dmarc"] = "FAIL"
            headers_analysis["suspicious_indicators"].append("DMARC authentication failed")
    
    # Analyse du chemin de routage (Received headers)
    received_headers = msg.get_all('Received') or []
    for received in received_headers:
        # Extraire les infos du serveur
        server_match = re.search(r'from\s+(\S+)\s+', str(received))
        if server_match:
            headers_analysis["routing_path"].append({
                "server": server_match.group(1),
                "full_header": str(received)[:200]  # Limiter la taille
            })
    
    # Détecter le spoofing
    from_header = msg.get('From', '')
    reply_to = msg.get('Reply-To', '')
    return_path = msg.get('Return-Path', '')
    
    # Extraire les domaines
    from_domain = re.search(r'@([^\s>]+)', from_header)
    reply_domain = re.search(r'@([^\s>]+)', reply_to) if reply_to else None
    
    if from_domain and reply_domain:
        if from_domain.group(1).lower() != reply_domain.group(1).lower():
            headers_analysis["suspicious_indicators"].append(
                f"Reply-To domain ({reply_domain.group(1)}) differs from From domain ({from_domain.group(1)})"
            )
    
    # Vérifier les caractères homographes (lookalike domains)
    if from_domain:
        domain = from_domain.group(1).lower()
        lookalike_patterns = [
            ('amazon', ['amaz0n', 'arnazon']),
            ('microsoft', ['microsofl', 'mircosoft']),
            ('google', ['googie', 'g00gle']),
            ('paypal', ['paypaI', 'paipal'])
        ]
        
        for legit, fakes in lookalike_patterns:
            for fake in fakes:
                if fake in domain:
                    headers_analysis["suspicious_indicators"].append(
                        f"Potential lookalike domain detected: {domain} (mimicking {legit})"
                    )
    
    # NOUVEAU : Détecter les headers typiques du marketing de masse
    list_unsubscribe = msg.get('List-Unsubscribe')
    precedence = msg.get('Precedence')
    
    if list_unsubscribe:
        headers_analysis["suspicious_indicators"].append("Bulk email detected (List-Unsubscribe header)")
    
    if precedence and precedence.lower() in ['bulk', 'list']:
        headers_analysis["suspicious_indicators"].append("Bulk email detected (Precedence: bulk/list)")
    
    # Vérifier les headers X-Mailer typiques
    x_mailer = msg.get('X-Mailer')
    if x_mailer and any(platform in x_mailer.lower() for platform in 
                        ['brevo', 'sendinblue', 'mailchimp', 'sendgrid']):
        headers_analysis["suspicious_indicators"].append(f"Marketing platform detected: {x_mailer}")
    

    return headers_analysis

def categorize_email(subject: str, content: str, headers: Dict) -> Dict[str, Any]:
    """
    Catégorise l'email pour adapter l'analyse
    """
    categorization = {
        "category": "unknown",
        "confidence": 0.0,
        "indicators": []
    }
    
    # Analyser le sujet et contenu
    subject_lower = subject.lower() if subject else ""
    content_lower = content.lower()[:1000]  # Premiers 1000 chars
    
    # Vérifier chaque catégorie
    category_scores = {}
    
    for category, keywords in EMAIL_CATEGORIES.items():
        score = 0
        found_keywords = []
        
        for keyword in keywords:
            if keyword in subject_lower:
                score += 2
                found_keywords.append(f"Subject: {keyword}")
            if keyword in content_lower:
                score += 1
                found_keywords.append(f"Content: {keyword}")
        
        if score > 0:
            category_scores[category] = {
                "score": score,
                "keywords": found_keywords
            }
    
    # Déterminer la catégorie principale
    if category_scores:
        best_category = max(category_scores.items(), key=lambda x: x[1]["score"])
        categorization["category"] = best_category[0]
        categorization["confidence"] = min(best_category[1]["score"] / 5.0, 1.0)
        categorization["indicators"] = best_category[1]["keywords"]
    
    # Cas spéciaux
    if "newsletter" in subject_lower or "edition" in subject_lower:
        categorization["category"] = "newsletter"
        categorization["confidence"] = 0.9
    
    return categorization

def analyze_urls(content: str, enrich: bool = True) -> Dict[str, Any]:
    """
    Analyse et enrichit toutes les URLs trouvées dans l'email.
    """
    urls_analysis = {
        "urls_found": [],
        "suspicious_urls": [],
        "url_shorteners": [],
        "malicious_domains": [],
        "enrichment_results": {},
        "statistics": {
            "total_urls": 0,
            "suspicious_count": 0,
            "malicious_count": 0
        }
    }
    
    # Pattern pour extraire les URLs
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    urls = re.findall(url_pattern, content)
    
    # Domaines de raccourcisseurs connus
    shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'short.link', 't.co']
    
    # Patterns suspects dans les URLs (patterns réduits pour éviter faux positifs)
    suspicious_patterns = [
        r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',  # IP au lieu de domaine
        r'@',  # Caractère @ dans l'URL
        r'\.tk|\.ml|\.ga|\.cf',  # TLDs souvent abusés
    ]

    # Patterns de tracking LEGITIMES (ne pas marquer comme suspects)
    legitimate_tracking_patterns = [
        r'utm_[a-z]+',  # UTM parameters
        r'[?&]user_id=',  # User tracking
        r'[?&]e_t=',  # Event tracking
        r'/email/click',  # Click tracking
        r'unsubscribe',  # Unsubscribe links
    ]
    
    unique_domains = set()
    
    # CORRECTION : Déplacer TOUT ce code à l'INTÉRIEUR de la boucle
    for url in urls:
        url_info = {
            "url": url,
            "domain": "",
            "is_shortened": False,
            "is_suspicious": False,
            "is_malicious": False,
            "is_legitimate": False,  # AJOUTER ce champ
            "suspicious_reasons": []
        }
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()  # Définir domain ICI
            url_info["domain"] = domain
            unique_domains.add(domain)
            
            # Vérifier si c'est un domaine légitime
            parsed_domain = domain.split('.')
            base_domain = '.'.join(parsed_domain[-2:]) if len(parsed_domain) >= 2 else domain

            if base_domain in LEGITIMATE_DOMAINS:
                url_info["is_legitimate"] = True
                # Réduire la suspicion pour les domaines légitimes
                url_info["is_suspicious"] = False
                url_info["suspicious_reasons"] = []
            else:
                # Vérifier les patterns suspects SEULEMENT pour les domaines non whitelistés
                for pattern in suspicious_patterns:
                    if re.search(pattern, url):
                        # Vérifier si c'est du tracking légitime
                        is_legitimate_tracking = any(
                            re.search(legit_pattern, url) 
                            for legit_pattern in legitimate_tracking_patterns
                        )
                        
                        if not is_legitimate_tracking:
                            url_info["is_suspicious"] = True
                            url_info["suspicious_reasons"].append(f"Matches suspicious pattern: {pattern}")
            
            # Vérifier si c'est un raccourcisseur
            if any(shortener in domain for shortener in shorteners):
                url_info["is_shortened"] = True
                url_info["is_suspicious"] = True
                url_info["suspicious_reasons"].append("URL shortener detected")
                urls_analysis["url_shorteners"].append(url)
            
            # Vérifier les ports non standard
            if parsed.port and parsed.port not in [80, 443]:
                url_info["is_suspicious"] = True
                url_info["suspicious_reasons"].append(f"Non-standard port: {parsed.port}")
            
        except Exception as e:
            logger.error(f"Error parsing URL {url}: {e}")
        
        urls_analysis["urls_found"].append(url_info)
        if url_info["is_suspicious"]:
            urls_analysis["suspicious_urls"].append(url)
    
    # Enrichissement avec threat intelligence
    if enrich and unique_domains:
        logger.info(f"Enriching {len(unique_domains)} unique domains...")
        
        for domain in list(unique_domains)[:10]:  # Limiter pour éviter rate limiting
            try:
                enrichment = enriched_ioc_lookup(domain)
                urls_analysis["enrichment_results"][domain] = enrichment
                
                # Mettre à jour les URLs avec les résultats
                if enrichment.get("overall_malicious"):
                    urls_analysis["malicious_domains"].append(domain)
                    urls_analysis["statistics"]["malicious_count"] += 1
                    
                    # Marquer toutes les URLs de ce domaine comme malveillantes
                    for url_info in urls_analysis["urls_found"]:
                        if url_info["domain"] == domain:
                            url_info["is_malicious"] = True
                            url_info["suspicious_reasons"].append(
                                f"Domain flagged as malicious (confidence: {enrichment.get('confidence_score', 0):.2f})"
                            )
                
            except Exception as e:
                logger.error(f"Error enriching domain {domain}: {e}")
    
    # Calculer les statistiques
    urls_analysis["statistics"]["total_urls"] = len(urls)
    urls_analysis["statistics"]["suspicious_count"] = len(urls_analysis["suspicious_urls"])
    
    return urls_analysis

def analyze_content(content: str) -> Dict[str, Any]:
    """
    Analyse le contenu textuel de l'email pour détecter les techniques de phishing.
    Version améliorée avec analyse contextuelle.
    """
    content_analysis = {
        "phishing_indicators": [],
        "urgency_indicators": [],
        "credential_requests": [],
        "financial_indicators": [],
        "threat_indicators": [],
        "spam_indicators": [],
        "social_engineering_score": 0,
        "language_analysis": {},
        "contextual_flags": []  # NOUVEAU
    }
    
    content_lower = content.lower()
    
    # NOUVEAU : Analyse contextuelle pour éviter les faux positifs
    def check_context(word: str, content: str, safe_contexts: List[str], threat_contexts: List[str]) -> bool:
        """Vérifie si un mot est dans un contexte menaçant ou sûr"""
        # Extraire 100 caractères avant et après le mot
        pos = content.find(word)
        if pos == -1:
            return False
            
        start = max(0, pos - 100)
        end = min(len(content), pos + len(word) + 100)
        context = content[start:end].lower()
        
        # Vérifier d'abord les contextes sûrs
        for safe in safe_contexts:
            if safe in context:
                return False  # Contexte sûr, pas une menace
        
        # Puis vérifier les contextes menaçants
        for threat in threat_contexts:
            if threat in context:
                return True  # Contexte menaçant confirmé
        
        return False  # Par défaut, pas une menace si pas de contexte clair
    
    # Patterns améliorés avec contexte
    patterns = {
        "urgency": {
            "patterns": [
                "urgent", "immediate action", "act now", "expires today",
                "limited time", "ends soon", "last chance", "final notice",
                "48 hours", "24 hours", "deadline"
            ],
            "weight": 10  
        },
        "spam_marketing": {
            "patterns": [
                "unsubscribe", "click here", "special offer", "discount",
                "sale", "promotion", "free", "winner", "congratulations"
            ],
            "weight": 15  
        },
        "credential_request": {
            "patterns": [
                "verify your account", "confirm your password", "update your information",
                "click here to login", "validate your", "secure your account"
            ],
            "weight": 25
        },
        "financial": {
            "patterns": [
                "payment required", "invoice", "refund", "tax", "prize",
                "bank account", "credit card", "bitcoin"
            ],
            "weight": 20
        }
    }
    
    # Mots à contexte variable
    contextual_words = {
        "fine": {
            "safe_contexts": ["fine print", "working fine", "fine quality", "fine products", "fine condition"],
            "threat_contexts": ["pay fine", "penalty", "legal fine", "court fine", "violation"],
            "base_weight": 5
        },
        "suspended": {
            "safe_contexts": ["temporarily suspended", "suspended animation", "suspended particles"],
            "threat_contexts": ["account suspended", "suspended immediately", "service suspended"],
            "base_weight": 15
        },
        "limited": {
            "safe_contexts": ["limited edition", "limited stock", "limited availability"],
            "threat_contexts": ["limited time to act", "limited time remaining", "limited time offer expires"],
            "base_weight": 5
        }
    }
    
    # Analyser chaque catégorie
    for category, config in patterns.items():
        found_patterns = []
        for pattern in config["patterns"]:
            if pattern in content_lower:
                found_patterns.append(pattern)
        
        if found_patterns:
            # Ajuster le poids selon le nombre de patterns trouvés
            weight = config["weight"]
            if len(found_patterns) == 1:
                weight = int(weight * 0.7)  # Réduire si un seul pattern
            
            content_analysis["social_engineering_score"] += weight
            
            if category == "urgency":
                content_analysis["urgency_indicators"] = found_patterns
            elif category == "credential_request":
                content_analysis["credential_requests"] = found_patterns
            elif category == "financial":
                content_analysis["financial_indicators"] = found_patterns
            elif category == "spam_marketing":
                content_analysis["spam_indicators"] = found_patterns
    
    # Analyser les mots contextuels
    for word, config in contextual_words.items():
        if word in content_lower:
            is_threat = check_context(
                word, 
                content_lower,
                config["safe_contexts"],
                config["threat_contexts"]
            )
            
            if is_threat:
                content_analysis["threat_indicators"].append(word)
                content_analysis["social_engineering_score"] += config["base_weight"]
                content_analysis["contextual_flags"].append(f"{word} used in threatening context")
            else:
                content_analysis["contextual_flags"].append(f"{word} used in safe context")
    
    # Analyse linguistique (inchangée mais avec poids réduits)
    misspellings = {
        "recieve": "receive",
        "loose": "lose",
        "there account": "their account",
        "you're account": "your account"
    }
    
    grammar_errors = sum(1 for wrong in misspellings if wrong in content_lower)
    if grammar_errors > 2:
        content_analysis["social_engineering_score"] += 5
    
    # Caps ratio
    caps_ratio = sum(1 for c in content if c.isupper()) / max(len(content), 1)
    if caps_ratio > 0.3:
        content_analysis["social_engineering_score"] += 3
    
    content_analysis["language_analysis"] = {
        "grammar_errors": grammar_errors,
        "caps_ratio": round(caps_ratio, 2),
        "content_length": len(content)
    }
    
    return content_analysis

# Remplacer la fonction analyze_attachments dans tool_email_analysis.py par celle-ci

def analyze_attachments(msg, sandbox_service: str = None, sandbox_api_key: str = None, 
                       sandbox_analysis: bool = True) -> Dict[str, Any]:
    """
    Analyse des pièces jointes avec architecture sandbox modulaire
    
    Cette fonction utilise une architecture flexible permettant de changer
    facilement de service sandbox (Hybrid Analysis, Any.run, etc.)
    
    Args:
        msg: Message email parsé
        sandbox_service: Service à utiliser ('hybrid_analysis', 'anyrun', etc.)
                        Si None, utilise SANDBOX_SERVICE de config.py
        sandbox_api_key: Clé API du service sandbox
                        Si None, utilise la clé correspondante de config.py
        sandbox_analysis: Activer l'analyse sandbox (peut prendre du temps)
    
    Returns:
        Analyse complète des pièces jointes avec résultats sandbox
    """
    import tempfile
    import os
    from tool_sandbox_analyzer import SandboxFactory, analyze_file_with_sandbox
    from config import SANDBOX_SERVICE, SANDBOX_DEFAULT_OPTIONS
    
    # Déterminer le service sandbox à utiliser
    if not sandbox_service:
        sandbox_service = SANDBOX_SERVICE
    
    logger.info(f"Using sandbox service: {sandbox_service}")
    
    # Structure de résultats
    attachments_analysis = {
        "attachments": [],
        "suspicious_attachments": [],
        "malicious_attachments": [],
        "sandbox_results": [],
        "sandbox_service": sandbox_service,
        "statistics": {
            "total_attachments": 0,
            "suspicious_count": 0,
            "malicious_count": 0,
            "sandbox_analyzed": 0,
            "confirmed_malware": 0
        },
        "threat_summary": {
            "max_threat_score": 0,
            "malware_families_detected": [],
            "iocs_extracted": {
                "domains": [],
                "ips": [],
                "urls": [],
                "file_hashes": []
            }
        }
    }
    
    # Extensions qui DOIVENT être analysées dans le sandbox
    MANDATORY_SANDBOX_EXTENSIONS = [
        '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', 
        '.vbs', '.js', '.jar', '.msi', '.application'
    ]
    
    # Extensions suspectes (analyse sandbox recommandée)
    SUSPICIOUS_EXTENSIONS = [
        '.zip', '.rar', '.7z', '.docm', '.xlsm', '.pptm',
        '.pdf', '.rtf', '.wsf', '.hta', '.iso', '.img'
    ]
    
    # Extensions doubles suspectes
    DOUBLE_EXTENSIONS = [
        '.pdf.exe', '.jpg.exe', '.doc.exe', '.txt.exe',
        '.png.exe', '.mp3.exe', '.mp4.exe'
    ]
    
    temp_dir = tempfile.mkdtemp(prefix="email_analysis_")
    
    try:
        for part in msg.walk():
            if part.get_content_disposition() == 'attachment':
                filename = part.get_filename() or "unknown_attachment"
                content = part.get_payload(decode=True)
                
                if not content:
                    continue
                
                attachment_info = {
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "size": len(content),
                    "extension": "",
                    "hashes": {},
                    "is_suspicious": False,
                    "is_malicious": False,
                    "suspicious_reasons": [],
                    "threat_score": 0,
                    "sandbox_analysis": None,
                    "reputation_check": None
                }
                
                # Calculer les hashes
                attachment_info["hashes"] = {
                    "md5": hashlib.md5(content).hexdigest(),
                    "sha1": hashlib.sha1(content).hexdigest(),
                    "sha256": hashlib.sha256(content).hexdigest()
                }
                
                # Extraire l'extension
                if '.' in filename:
                    attachment_info["extension"] = filename[filename.rfind('.'):].lower()
                
                # ✅ ÉTAPE 1 : Détection d'anomalies
                # Vérifier les doubles extensions
                filename_lower = filename.lower()
                for double_ext in DOUBLE_EXTENSIONS:
                    if filename_lower.endswith(double_ext):
                        attachment_info["is_suspicious"] = True
                        attachment_info["suspicious_reasons"].append(f"Double extension detected: {double_ext}")
                        attachment_info["threat_score"] = 80
                        break
                
                # Vérifier les caractères Unicode suspects (RTL override, etc.)
                if '\u202e' in filename:  # Right-to-Left Override
                    attachment_info["is_suspicious"] = True
                    attachment_info["suspicious_reasons"].append("RTL override character detected")
                    attachment_info["threat_score"] = 70
                
                # ✅ ÉTAPE 2 : Vérification de réputation (VirusTotal)
                if enriched_ioc_lookup:
                    try:
                        reputation = enriched_ioc_lookup(attachment_info["hashes"]["sha256"])
                        attachment_info["reputation_check"] = reputation
                        
                        # Analyser le verdict
                        # Analyser le verdict - CORRECTION: utiliser 'overall_malicious' au lieu de 'is_malicious'
                        if reputation and reputation.get("overall_malicious"):
                            attachment_info["is_malicious"] = True
                            attachment_info["threat_score"] = max(
                                attachment_info["threat_score"],
                                reputation.get("confidence_score", 0) * 100  # Convertir en score sur 100
                            )
                            # Compter les détections malveillantes
                            malicious_count = 0
                            for source, data in reputation.get("sources", {}).items():
                                if data.get("malicious"):
                                    malicious_count += 1
                            attachment_info["suspicious_reasons"].append(
                                f"Threat Intelligence: {malicious_count} source(s) flagged as malicious"
                            )
                    except Exception as e:
                        logger.error(f"Reputation check failed for {filename}: {str(e)}")
                
                # ✅ ÉTAPE 3 : Décider si analyse sandbox nécessaire
                extension = attachment_info["extension"]
                needs_sandbox = False
                sandbox_priority = "low"
                
                # Fichiers exécutables = PRIORITÉ CRITIQUE
                if extension in MANDATORY_SANDBOX_EXTENSIONS:
                    needs_sandbox = True
                    sandbox_priority = "critical"
                    attachment_info["is_suspicious"] = True
                    attachment_info["suspicious_reasons"].append(f"Executable file type: {extension}")
                
                # Fichiers suspects = PRIORITÉ MOYENNE
                elif extension in SUSPICIOUS_EXTENSIONS:
                    needs_sandbox = True
                    sandbox_priority = "medium"
                    attachment_info["suspicious_reasons"].append(f"Suspicious file type: {extension}")
                
                # Si déjà identifié comme malveillant = PRIORITÉ HAUTE
                elif attachment_info["is_malicious"]:
                    needs_sandbox = True
                    sandbox_priority = "high"
                
                # Fichiers de taille suspecte
                if attachment_info["size"] < 1024:  # < 1KB
                    attachment_info["suspicious_reasons"].append("Unusually small file")
                elif attachment_info["size"] > 50 * 1024 * 1024:  # > 50MB
                    attachment_info["suspicious_reasons"].append("Large file size")
                
                # ✅ ÉTAPE 4 : Analyse Sandbox avec architecture modulaire
                if sandbox_analysis and needs_sandbox:
                    logger.info(f"Submitting {filename} for {sandbox_service} analysis (priority: {sandbox_priority})")
                    
                    # Sauvegarder temporairement le fichier
                    temp_file_path = os.path.join(temp_dir, filename)
                    with open(temp_file_path, 'wb') as temp_file:
                        temp_file.write(content)
                    
                    try:
                        # Récupérer les options par défaut pour ce service
                        service_options = SANDBOX_DEFAULT_OPTIONS.get(sandbox_service, {})
                        
                        # Décider si attendre les résultats selon la priorité
                        wait_for_results = sandbox_priority in ["critical", "high"] or service_options.get('wait_for_results', True)
                        
                        # Utiliser la fonction helper avec l'architecture modulaire
                        sandbox_result = analyze_file_with_sandbox(
                            file_path=temp_file_path,
                            service=sandbox_service,
                            api_key=sandbox_api_key,
                            wait_for_results=wait_for_results
                        )
                        
                        attachment_info["sandbox_analysis"] = sandbox_result
                        attachments_analysis["sandbox_results"].append({
                            "filename": filename,
                            "result": sandbox_result
                        })
                        
                        # Traiter les résultats sandbox
                        if sandbox_result.get("success"):
                            attachments_analysis["statistics"]["sandbox_analyzed"] += 1
                            
                            # Mettre à jour le score de menace
                            sandbox_score = sandbox_result.get("threat_score", 0)
                            if sandbox_score is not None and sandbox_score > attachment_info["threat_score"]:
                                attachment_info["threat_score"] = sandbox_score
                            
                            # Verdict du sandbox
                            verdict = sandbox_result.get("verdict", "").lower()
                            if verdict == "malicious":
                                attachment_info["is_malicious"] = True
                                attachment_info["suspicious_reasons"].append(
                                    f"{sandbox_service} verdict: MALICIOUS (score: {sandbox_score})"
                                )
                                attachments_analysis["statistics"]["confirmed_malware"] += 1
                            elif verdict == "suspicious":
                                attachment_info["is_suspicious"] = True
                                attachment_info["suspicious_reasons"].append(
                                    f"{sandbox_service} verdict: SUSPICIOUS (score: {sandbox_score})"
                                )
                            
                            # Extraire les familles de malware
                            malware_families = sandbox_result.get("malware_families", [])
                            if malware_families:
                                attachments_analysis["threat_summary"]["malware_families_detected"].extend(malware_families)
                                attachment_info["suspicious_reasons"].append(
                                    f"Malware families: {', '.join(malware_families)}"
                                )
                            
                            # Extraire les IOCs
                            iocs = sandbox_result.get("iocs_extracted", {})
                            for ioc_type in ["domains", "ips", "urls", "file_hashes"]:
                                if ioc_type in iocs:
                                    attachments_analysis["threat_summary"]["iocs_extracted"][ioc_type].extend(
                                        iocs.get(ioc_type, [])
                                    )
                        
                        elif sandbox_result.get("source") == "pending":
                            attachment_info["sandbox_analysis"] = {
                                "status": "pending",
                                "job_id": sandbox_result.get("job_id"),
                                "message": f"Analysis in progress on {sandbox_service}"
                            }
                    
                    except Exception as e:
                        logger.error(f"{sandbox_service} analysis failed for {filename}: {str(e)}")
                        attachment_info["sandbox_analysis"] = {
                            "error": str(e),
                            "status": "failed",
                            "service": sandbox_service
                        }
                    
                    finally:
                        # Nettoyer le fichier temporaire
                        if os.path.exists(temp_file_path):
                            os.remove(temp_file_path)
                
                # ✅ ÉTAPE 5 : Classification finale
                if attachment_info["threat_score"] >= 70:
                    attachment_info["is_malicious"] = True
                    attachments_analysis["malicious_attachments"].append(filename)
                elif attachment_info["threat_score"] >= 30 or attachment_info["suspicious_reasons"]:
                    attachment_info["is_suspicious"] = True
                    attachments_analysis["suspicious_attachments"].append(filename)
                
                # Mettre à jour le score de menace maximum
                if attachment_info["threat_score"] > attachments_analysis["threat_summary"]["max_threat_score"]:
                    attachments_analysis["threat_summary"]["max_threat_score"] = attachment_info["threat_score"]
                
                attachments_analysis["attachments"].append(attachment_info)
        
        # ✅ ÉTAPE 6 : Statistiques finales
        attachments_analysis["statistics"]["total_attachments"] = len(attachments_analysis["attachments"])
        attachments_analysis["statistics"]["suspicious_count"] = len(attachments_analysis["suspicious_attachments"])
        attachments_analysis["statistics"]["malicious_count"] = len(attachments_analysis["malicious_attachments"])
        
        # Dédupliquer les IOCs et malware families
        for ioc_type in attachments_analysis["threat_summary"]["iocs_extracted"]:
            attachments_analysis["threat_summary"]["iocs_extracted"][ioc_type] = list(set(
                attachments_analysis["threat_summary"]["iocs_extracted"][ioc_type]
            ))
        attachments_analysis["threat_summary"]["malware_families_detected"] = list(set(
            attachments_analysis["threat_summary"]["malware_families_detected"]
        ))
        
        # Ajouter des recommandations basées sur l'analyse
        attachments_analysis["recommendations"] = generate_attachment_recommendations(attachments_analysis)
        
        return attachments_analysis
        
    finally:
        # Nettoyer le répertoire temporaire
        import shutil
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)

def extract_images_from_email(msg, email_content: str) -> List[Dict]:
    """
    Extrait UNIQUEMENT les images sans les analyser
    Retourne les données brutes pour l'AI externe
    """
    from bs4 import BeautifulSoup
    images = []
    
    logger.info("=== DÉBUT EXTRACTION D'IMAGES ===")
    
    # 1. VÉRIFIER TOUTES LES PARTIES DU MESSAGE
    part_count = 0
    for part in msg.walk():
        part_count += 1
        content_type = part.get_content_type()
        content_disposition = part.get_content_disposition()
        
        logger.info(f"Part {part_count}: Type={content_type}, Disposition={content_disposition}")
        
        # Chercher les images
        if content_type and content_type.startswith('image/'):
            logger.info(f"✓ Image trouvée via content-type: {content_type}")
            try:
                content = part.get_payload(decode=True)
                if content:
                    filename = part.get_filename() or f"image_{part_count}"
                    images.append({
                        "type": "attachment",
                        "content": content,
                        "filename": filename,
                        "content_type": content_type,
                        "content_id": part.get('Content-ID', '').strip('<>'),
                        "size": len(content)
                    })
                    logger.info(f"  → Image extraite: {filename} ({len(content)} bytes)")
            except Exception as e:
                logger.error(f"Erreur extraction image attachment: {e}")
    
    # 2. PARSER LE HTML POUR TROUVER LES IMAGES INTÉGRÉES
    if email_content:
        logger.info("=== ANALYSE DU CONTENU HTML/TEXTE ===")
        soup = BeautifulSoup(email_content, 'html.parser')
        
        # Chercher TOUTES les balises img
        img_tags = soup.find_all('img')
        logger.info(f"Nombre de balises <img> trouvées: {len(img_tags)}")
        
        for idx, img_tag in enumerate(img_tags):
            src = img_tag.get('src', '')
            logger.info(f"Image {idx+1}: src={src[:100]}...")
            
            if src.startswith('data:image'):
                # Image encodée en base64
                logger.info(f"  → Type: Base64 embedded")
                try:
                    header, data = src.split(',', 1)
                    image_data = base64.b64decode(data)
                    mime_type = header.split(':')[1].split(';')[0]
                    images.append({
                        "type": "embedded_base64",
                        "content": image_data,
                        "filename": f"embedded_image_{idx}",
                        "content_type": mime_type,
                        "src": src[:100] + "...",
                        "size": len(image_data)
                    })
                    logger.info(f"  → Base64 image extraite ({len(image_data)} bytes)")
                except Exception as e:
                    logger.error(f"Erreur décodage base64: {e}")
                    
            elif src.startswith(('http://', 'https://')):
                # Image externe
                logger.info(f"  → Type: External URL")
                images.append({
                    "type": "external",
                    "url": src,
                    "alt_text": img_tag.get('alt', ''),
                    "width": img_tag.get('width', ''),
                    "height": img_tag.get('height', '')
                })
                
            elif src.startswith('cid:'):
                # Image CID (Content-ID)
                cid = src[4:]
                logger.info(f"  → Type: CID reference ({cid})")
    
    # 3. MÉTHODE ALTERNATIVE : Chercher des patterns d'images dans le contenu brut
    if len(images) == 0 and email_content:
        logger.info("=== RECHERCHE ALTERNATIVE D'IMAGES ===")
        # Chercher des patterns base64
        base64_pattern = r'data:image/(png|jpg|jpeg|gif|bmp);base64,([A-Za-z0-9+/=]+)'
        matches = re.findall(base64_pattern, email_content)
        logger.info(f"Patterns base64 trouvés: {len(matches)}")
        
        for idx, (img_type, base64_data) in enumerate(matches):
            try:
                image_data = base64.b64decode(base64_data)
                images.append({
                    "type": "embedded_base64_regex",
                    "content": image_data,
                    "filename": f"regex_image_{idx}",
                    "content_type": f"image/{img_type}",
                    "size": len(image_data)
                })
                logger.info(f"  → Image extraite via regex ({len(image_data)} bytes)")
            except Exception as e:
                logger.error(f"Erreur décodage base64 via regex: {e}")
    
    logger.info(f"=== TOTAL IMAGES EXTRAITES: {len(images)} ===")
    return images

def analyze_images(msg, email_content: str = None, use_external_ai: bool = True) -> Dict[str, Any]:
    """
    Analyse des images de l'email avec OCR et détection QR
    
    Args:
        msg: Message email parsé
        email_content: Contenu HTML/texte de l'email (pour extraction d'images externes)
        use_external_ai: Paramètre conservé pour compatibilité (non utilisé)
        
    Returns:
        Analyse complète des images
    """
    from bs4 import BeautifulSoup
    import tempfile
    import os
    
    # Utiliser notre nouveau module
    analyzer = ImageAnalyzer()
    
    # Structure de résultats compatible avec l'ancienne
    images_analysis = {
        "images_found": [],
        "tracking_pixels": [],
        "qr_codes": [],
        "ocr_suspicious_text": [],
        "brand_spoofing_detected": [],  # On garde pour compatibilité
        "external_images": [],
        "embedded_images": [],
        "statistics": {
            "total_images": 0,
            "external_images_count": 0,
            "embedded_images_count": 0,
            "tracking_pixels_count": 0,
            "qr_codes_count": 0,
            "suspicious_count": 0
        }
    }
    
    try:
        # ÉTAPE 1 : Extraire les images externes du HTML
        if email_content:
            soup = BeautifulSoup(email_content, 'html.parser')
            
            # Chercher toutes les balises img
            for img_tag in soup.find_all('img'):
                src = img_tag.get('src', '')
                if src and (src.startswith('http://') or src.startswith('https://')):
                    images_analysis["external_images"].append({
                        "url": src,
                        "alt": img_tag.get('alt', ''),
                        "width": img_tag.get('width', ''),
                        "height": img_tag.get('height', '')
                    })
                    images_analysis["statistics"]["external_images_count"] += 1
                    
                    # Détecter les tracking pixels basé sur l'URL et dimensions
                    width = str(img_tag.get('width', '')).replace('px', '')
                    height = str(img_tag.get('height', '')).replace('px', '')
                    
                    is_tracking = False
                    tracking_reasons = []
                    
                    # Vérifier dimensions
                    try:
                        if width.isdigit() and height.isdigit():
                            w, h = int(width), int(height)
                            if w <= 5 and h <= 5:
                                is_tracking = True
                                tracking_reasons.append(f"Tiny dimensions: {w}x{h}")
                    except:
                        pass
                    
                    # Vérifier patterns dans l'URL
                    tracking_patterns = ['track', 'pixel', 'beacon', 'analytics', '/open/', '/read/']
                    for pattern in tracking_patterns:
                        if pattern in src.lower():
                            is_tracking = True
                            tracking_reasons.append(f"URL pattern: {pattern}")
                            break
                    
                    if is_tracking:
                        images_analysis["tracking_pixels"].append({
                            "url": src,
                            "reasons": tracking_reasons
                        })
                        images_analysis["statistics"]["tracking_pixels_count"] += 1
        
        # ÉTAPE 2 : Analyser les images embarquées (pièces jointes)
        embedded_count = 0
        
        for part in msg.walk():
            content_type = part.get_content_type()
            
            if content_type.startswith('image/'):
                filename = part.get_filename() or f"image_{embedded_count}"
                embedded_count += 1
                
                try:
                    # Extraire le contenu
                    image_data = part.get_payload(decode=True)
                    
                    if image_data:
                        # Créer un fichier temporaire pour l'analyse
                        with tempfile.NamedTemporaryFile(delete=False, suffix='.img') as tmp_file:
                            tmp_file.write(image_data)
                            tmp_path = tmp_file.name
                        
                        try:
                            # Analyser avec notre module
                            analysis = analyzer.analyze_image_comprehensive(tmp_path, filename)
                            
                            # Ajouter aux résultats
                            images_analysis["embedded_images"].append({
                                "filename": filename,
                                "size": len(image_data),
                                "content_type": content_type
                            })
                            
                            # ✅ NOUVEAU : Incrémenter TOUJOURS les compteurs ICI
                            images_analysis["statistics"]["total_images"] += 1
                            images_analysis["statistics"]["embedded_images_count"] += 1
                            
                            # ✅ NOUVEAU : Ajouter dans images_found
                            images_analysis["images_found"].append({
                                "filename": filename,
                                "size": len(image_data),
                                "content_type": content_type,
                                "has_qr": len(analysis.qr_codes_detailed) > 0 if hasattr(analysis, 'qr_codes_detailed') else False,
                                "has_ocr_text": bool(analysis.ocr_full_text) if hasattr(analysis, 'ocr_full_text') else False
                            })
                            
                            # Si OCR trouve du texte
                            if analysis.ocr_full_text: 
                                # Vérifier si le texte est suspect
                                suspicious_keywords = ['urgent', 'verify', 'suspended', 'click here', 
                                                    'confirm', 'update', 'expire', 'limited']
                                text_lower = analysis.ocr_full_text.lower()
                                
                                for keyword in suspicious_keywords:
                                    if keyword in text_lower:
                                        images_analysis["ocr_suspicious_text"].append({
                                            "source": filename,
                                            "text": analysis.ocr_full_text[:200],
                                            "keyword_found": keyword
                                        })
                                        images_analysis["statistics"]["suspicious_count"] += 1
                                        break
                            
                            # Si QR codes trouvés  
                            if analysis.qr_codes_detailed:
                                for qr_detail in analysis.qr_codes_detailed:
                                    # Extraire les données du QR depuis le dictionnaire
                                    qr_data = qr_detail.get('raw_data', qr_detail.get('data', 'Unknown'))
                                    
                                    images_analysis["qr_codes"].append({
                                        "source": filename,
                                        "data": qr_data,
                                        "is_suspicious": True
                                    })
                                
                                # Mettre à jour les statistiques QR uniquement
                                images_analysis["statistics"]["qr_codes_count"] += len(analysis.qr_codes_detailed)
                                images_analysis["statistics"]["suspicious_count"] += 1
                                # ✅ PAS de total_images ICI - on l'a déjà fait plus haut
                            
                            # Si c'est un pixel de tracking
                            if analysis.image_properties.get('is_tracking_pixel', False):
                                images_analysis["tracking_pixels"].append({
                                    "filename": filename,
                                    "reasons": ["Detected as tracking pixel by size analysis"]
                                })
                                images_analysis["statistics"]["tracking_pixels_count"] += 1
                            
                            images_analysis["statistics"]["embedded_images_count"] += 1
                            
                        finally:
                            # Nettoyer le fichier temporaire
                            if os.path.exists(tmp_path):
                                os.unlink(tmp_path)
                                
                except Exception as e:
                    logger.error(f"Erreur analyse image {filename}: {e}")
                    images_analysis["embedded_images"].append({
                        "filename": filename,
                        "error": str(e)
                    })
        
        # ÉTAPE 3 : Compiler les statistiques finales
        images_analysis["statistics"]["total_images"] = (
            images_analysis["statistics"]["external_images_count"] + 
            images_analysis["statistics"]["embedded_images_count"]
        )
        
        # Générer la liste des images trouvées
        for img in images_analysis["external_images"]:
            images_analysis["images_found"].append({
                "type": "external",
                "filename": img.get("url", "N/A")
            })
        
        for img in images_analysis["embedded_images"]:
            images_analysis["images_found"].append({
                "type": "embedded", 
                "filename": img.get("filename", "N/A")
            })
        
        # Générer le résumé
        images_analysis["detailed_report"] = generate_detailed_image_report(images_analysis)
    
        return images_analysis
        
    except Exception as e:
        logger.error(f"Erreur dans analyze_images: {str(e)}")
        return images_analysis
    
    
    
def analyze_email_file(email_path: str, enrich: bool = True) -> Dict[str, Any]:
    """
    Fonction principale d'analyse d'email avec toutes les sous-analyses.
    """
    try:
        # Parser l'email
        with open(email_path, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        
        # Extraire le contenu
        body_parts = []
        html_content = ""  # Pour garder le HTML séparé
        
        for part in msg.walk():
            if part.get_content_type() == 'text/plain':
                try:
                    content = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    body_parts.append(content)
                except:
                    pass
            elif part.get_content_type() == 'text/html':
                try:
                    html_content = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    body_parts.append(html_content)
                except:
                    pass
        
        email_content = "\n".join(body_parts)
        
        # Effectuer toutes les analyses
        headers_analysis = analyze_headers(msg)
        urls_analysis = analyze_urls(email_content, enrich=enrich)
        content_analysis = analyze_content(email_content)
        attachments_analysis = analyze_attachments(msg)
        
        # ⚡ NOUVEAU : VRAIMENT appeler analyze_images !
        logger.info("Analyzing images in email...")
        images_analysis = analyze_images(msg, html_content or email_content)
        logger.info(f"Found {images_analysis['statistics']['total_images']} images")
        
        # Calculer le score et le verdict
        phishing_score, verdict = calculate_phishing_score(
            headers_analysis, urls_analysis, content_analysis, attachments_analysis, email_content
        )
        
        # ⚡ NOUVEAU : Ajuster le score basé sur l'analyse d'images RÉELLE
        if images_analysis["statistics"]["qr_codes_count"] > 0:
            phishing_score += 20  # QR codes sont très risqués
            logger.info(f"QR code detected, adding 20 to score")
            
        if images_analysis["statistics"]["tracking_pixels_count"] > 0:
            phishing_score += 10
            logger.info(f"Tracking pixels detected, adding 10 to score")
            
        if images_analysis["statistics"]["suspicious_count"] > 0:
            phishing_score += 15
            logger.info(f"Suspicious images detected, adding 15 to score")
        
        # Re-calculer le verdict si nécessaire
        if phishing_score >= 50:
            verdict = "MALICIOUS"
        elif phishing_score >= 20:
            verdict = "SUSPICIOUS"
        
        # Compiler le résultat final
        result = {
            "email_path": email_path,
            "analysis_timestamp": datetime.now().isoformat(),
            "verdict": verdict,
            "phishing_score": phishing_score,
            "headers_analysis": headers_analysis,
            "urls_analysis": urls_analysis,
            "content_analysis": content_analysis,
            "attachments_analysis": attachments_analysis,
            "images_analysis": images_analysis,  # ⚡ Maintenant REMPLI !
            "ioc_summary": {
                "malicious_domains": urls_analysis.get("malicious_domains", []),
                "malicious_files": attachments_analysis.get("malicious_attachments", []),
                "suspicious_urls": urls_analysis.get("suspicious_urls", []),
                "url_shorteners": urls_analysis.get("url_shorteners", []),
                "qr_codes": [qr.get("data", "Unknown") for qr in images_analysis.get("qr_codes", [])],  # ✅ CORRECTION
                "tracking_pixels_count": images_analysis["statistics"]["tracking_pixels_count"],
                "suspicious_images_count": images_analysis["statistics"]["suspicious_count"]
            },
            "executive_summary": generate_executive_summary(
                verdict, phishing_score, headers_analysis, 
                urls_analysis, content_analysis, attachments_analysis,
                images_analysis  # ⚡ Passer les VRAIES données
            )
        }
        
        return result
        
    except Exception as e:
        logger.error(f"Error analyzing email: {str(e)}")
        import traceback
        logger.error(traceback.format_exc())
        
        return {
            "error": str(e),
            "email_path": email_path,
            "verdict": "ERROR"
        }

def generate_attachment_recommendations(analysis: Dict[str, Any]) -> List[str]:
    """
    Génère des recommandations basées sur l'analyse des pièces jointes
    """
    recommendations = []
    
    malicious_count = analysis["statistics"]["malicious_count"]
    confirmed_malware = analysis["statistics"]["confirmed_malware"]
    max_threat_score = analysis["threat_summary"]["max_threat_score"]
    
    if confirmed_malware > 0:
        recommendations.append("🚨 CRITICAL: Confirmed malware detected via sandbox analysis")
        recommendations.append("→ Block sender immediately")
        recommendations.append("→ Quarantine all emails from this sender")
        recommendations.append("→ Scan recipient systems for compromise")
        
        # IOCs pour blocking
        iocs = analysis["threat_summary"]["iocs_extracted"]
        if iocs["domains"]:
            recommendations.append(f"→ Block domains: {', '.join(iocs['domains'][:5])}")
        if iocs["ips"]:
            recommendations.append(f"→ Block IPs: {', '.join(iocs['ips'][:5])}")
    
    elif malicious_count > 0:
        recommendations.append("⚠️ HIGH RISK: Malicious attachments detected via reputation")
        recommendations.append("→ Verify with additional analysis")
        recommendations.append("→ Monitor recipient activities")
    
    elif max_threat_score > 30:
        recommendations.append("⚠️ SUSPICIOUS: Files require manual review")
        recommendations.append("→ Isolate attachments for further analysis")
    
    else:
        recommendations.append("✅ No immediate threats detected in attachments")
    
    # Recommandations spécifiques aux familles de malwares
    malware_families = analysis["threat_summary"]["malware_families_detected"]
    if malware_families:
        unique_families = list(set(malware_families))
        recommendations.append(f"🦠 Malware families detected: {', '.join(unique_families)}")
        
        # Recommandations spécifiques par famille
        for family in unique_families:
            if "trojan" in family.lower():
                recommendations.append("→ Check for data exfiltration and C2 communications")
            elif "ransomware" in family.lower():
                recommendations.append("→ Verify backup integrity and network segmentation")
            elif "banking" in family.lower():
                recommendations.append("→ Monitor financial transactions and credentials")
    
    return recommendations

def generate_executive_summary(verdict: str, score: int, headers: Dict, 
                             urls: Dict, content: Dict, attachments: Dict,
                             images: Dict) -> str:
    """
    Génère un résumé exécutif de l'analyse.
    """
    summary_parts = []
    
    # Verdict principal
    if verdict == "MALICIOUS":
        summary_parts.append(f"⚠️ MALICIOUS EMAIL DETECTED (Score: {score}/100)")
    elif verdict == "SUSPICIOUS":
        summary_parts.append(f"⚠️ SUSPICIOUS EMAIL (Score: {score}/100)")
    else:
        summary_parts.append(f"✅ EMAIL APPEARS CLEAN (Score: {score}/100)")
    
    # Points clés
    key_findings = []
    
    # Problèmes d'authentification
    auth_issues = []
    for auth_type in ["spf", "dkim", "dmarc"]:
        if headers["authentication"][auth_type] == "FAIL":
            auth_issues.append(auth_type.upper())
    
    if auth_issues:
        key_findings.append(f"Authentication failures: {', '.join(auth_issues)}")
    
    # URLs malveillantes
    if urls["statistics"]["malicious_count"] > 0:
        key_findings.append(f"Found {urls['statistics']['malicious_count']} MALICIOUS domains")
    
    # Indicateurs de phishing
    if content["social_engineering_score"] > 30:
        indicators = []
        if content["urgency_indicators"]:
            indicators.append("urgency tactics")
        if content["credential_requests"]:
            indicators.append("credential harvesting")
        if content["threat_indicators"]:
            indicators.append("threats")
        
        if indicators:
            key_findings.append(f"Social engineering detected: {', '.join(indicators)}")
    
    # Pièces jointes
    if attachments["statistics"]["malicious_count"] > 0:
        key_findings.append(f"Found {attachments['statistics']['malicious_count']} MALICIOUS attachments")
    elif attachments["statistics"]["suspicious_count"] > 0:
        key_findings.append(f"Found {attachments['statistics']['suspicious_count']} suspicious attachments")
    
    # Images
    if images.get("statistics", {}).get("qr_codes_count", 0) > 0:
        key_findings.append(f"Found {images['statistics']['qr_codes_count']} QR codes - potential phishing vector")
    
    if images.get("statistics", {}).get("tracking_pixels_count", 0) > 0:
        key_findings.append(f"Found {images['statistics']['tracking_pixels_count']} tracking pixels")
    
    if images.get("ocr_suspicious_text"):
        key_findings.append("Suspicious text detected in images via OCR")
    

    # Compiler le résumé
    if key_findings:
        summary_parts.append("\nKey findings:")
        summary_parts.extend([f"• {finding}" for finding in key_findings])
    
    return "\n".join(summary_parts)

def analyze_email_direct(email_path: str) -> Dict[str, Any]:
    """
    Version simplifiée pour analyse rapide sans investigation IA complète.
    Parfait pour des checks rapides ou des APIs.
    """
    try:
        # Analyse complète mais sans enrichissement pour la rapidité
        result = analyze_email_file(email_path, enrich=False)
        
        # Format simplifié pour sortie directe
        simplified_result = {
            "verdict": result["verdict"],
            "score": result["phishing_score"],
            "summary": result["executive_summary"],
            "quick_indicators": {
                "authentication_ok": all(
                    result["headers_analysis"]["authentication"][auth] != "FAIL" 
                    for auth in ["spf", "dkim", "dmarc"]
                ),
                "suspicious_urls": len(result["urls_analysis"]["suspicious_urls"]),
                "phishing_detected": len(result["content_analysis"]["phishing_indicators"]) > 0,
                "dangerous_attachments": result["attachments_analysis"]["statistics"]["suspicious_count"] > 0
            },
            "recommended_action": get_recommended_action(result["verdict"], result["phishing_score"])
        }
        
        return simplified_result
        
    except Exception as e:
        return {
            "verdict": "ERROR",
            "error": str(e),
            "recommended_action": "Manual review required"
        }

def get_recommended_action(verdict: str, score: int) -> str:
    """
    Retourne l'action recommandée basée sur le verdict.
    """
    if verdict == "MALICIOUS":
        return "BLOCK IMMEDIATELY - Quarantine email and notify security team"
    elif verdict == "SUSPICIOUS":
        if score > 60:
            return "QUARANTINE - High risk, require manual review"
        else:
            return "FLAG FOR REVIEW - Medium risk, monitor user actions"
    else:
        return "DELIVER - Email appears legitimate"
    
def calculate_phishing_score(headers_analysis: Dict, urls_analysis: Dict, 
                           content_analysis: Dict, attachments_analysis: Dict,
                           email_content: str) -> Tuple[int, str]:
    """
    Calcule un score de phishing adapté à la catégorie d'email
    """
    score = 0
    
    # NOUVEAU : Whitelist de domaines de confiance avec facteurs de réduction
    TRUSTED_SENDERS = {
        # E-commerce et marketplaces
        'alibaba.com': {'trust_factor': 0.3, 'requires_all_auth': True},
        'amazon.com': {'trust_factor': 0.3, 'requires_all_auth': True},
        'ebay.com': {'trust_factor': 0.3, 'requires_all_auth': True},
        
        # Tech companies
        'microsoft.com': {'trust_factor': 0.2, 'requires_all_auth': True},
        'google.com': {'trust_factor': 0.2, 'requires_all_auth': True},
        'anthropic.com': {'trust_factor': 0.1, 'requires_all_auth': True},
        
        # Payment processors
        'stripe.com': {'trust_factor': 0.2, 'requires_all_auth': True},
        'paypal.com': {'trust_factor': 0.2, 'requires_all_auth': True},
        
        # Email marketing platforms (plus de tolérance)
        'mailchimp.com': {'trust_factor': 0.5, 'requires_all_auth': False},
        'sendgrid.net': {'trust_factor': 0.5, 'requires_all_auth': False},
        'sendinblue.com': {'trust_factor': 0.5, 'requires_all_auth': False}
    }
    
    # Extraire le domaine de l'expéditeur
    sender_domain = None
    from_header = headers_analysis.get("key_headers", {}).get("From", "")
    if "@" in from_header:
        sender_domain = from_header.split("@")[-1].split(">")[0].strip().lower()
    
    # Calculer le facteur de confiance
    trust_factor = 1.0
    for trusted_domain, config in TRUSTED_SENDERS.items():
        if sender_domain and trusted_domain in sender_domain:
            # Vérifier les conditions d'authentification
            auth_passed = all(
                headers_analysis["authentication"][k] == "PASS" 
                for k in ["spf", "dkim", "dmarc"]
            )
            
            if auth_passed or not config['requires_all_auth']:
                trust_factor = config['trust_factor']
                logger.info(f"Trusted sender detected: {sender_domain}, applying trust factor: {trust_factor}")
                break
    
    # 1. Score basé sur les en-têtes (max 20 points)
    auth_score = 0
    for auth_type in ["spf", "dkim", "dmarc"]:
        if headers_analysis["authentication"][auth_type] == "FAIL":
            auth_score += 7
        elif headers_analysis["authentication"][auth_type] == "NOT_CHECKED":
            auth_score += 5
    
    # Si TOUS sont NOT_CHECKED, c'est plus suspect
    if all(headers_analysis["authentication"][k] == "NOT_CHECKED" for k in ["spf", "dkim", "dmarc"]):
        auth_score += 10  # Bonus de suspicion
    
    score += auth_score
    
    # 2. Score basé sur les URLs (max 30 points)
    # Réduire l'impact pour les domaines de confiance
    url_penalty = 0
    if urls_analysis["statistics"]["malicious_count"] > 0:
        url_penalty = 30
    elif urls_analysis["statistics"]["suspicious_count"] > 0:
        suspicious_urls = urls_analysis["statistics"]["suspicious_count"]
        # Si domaine de confiance, réduire la pénalité
        if trust_factor < 1.0:
            url_penalty = min(suspicious_urls * 3, 15)  # Max 15 au lieu de 25
        else:
            url_penalty = min(suspicious_urls * 5, 25)
    
    score += url_penalty
    
    # 3. Score basé sur le contenu (max 30 points)
    content_score = content_analysis.get("social_engineering_score", 0)
    
    # Ajuster selon la catégorie ET le trust factor
    email_category = categorize_email(
        headers_analysis.get("key_headers", {}).get("Subject", ""),
        email_content,
        headers_analysis
    ).get("category", "unknown")

    if email_category == "newsletter" and trust_factor < 0.5:
        content_score = int(content_score * 0.3)
    elif email_category == "marketing" and trust_factor < 0.5:
        content_score = int(content_score * 0.5)
    elif email_category == "transactional":
        content_score = int(content_score * 0.4)
    
    score += min(content_score, 30)
    
    # 4. Score basé sur les pièces jointes (max 20 points)
    if attachments_analysis["statistics"]["malicious_count"] > 0:
        score += 20
    elif attachments_analysis["statistics"]["suspicious_count"] > 0:
        score += min(attachments_analysis["statistics"]["suspicious_count"] * 5, 15)
    
    # Appliquer le facteur de confiance global
    score = int(score * trust_factor)
    
    # Déterminer le verdict avec des seuils adaptés
    if trust_factor < 0.5:  # Domaine très fiable
        if score >= 60:  # Augmenter le seuil
            verdict = "SUSPICIOUS" 
        elif score >= 40:
            verdict = "MARKETING"  # Nouvelle catégorie
        else:
            verdict = "CLEAN"
    else:  # Domaine normal ou inconnu
        if score >= 50:
            verdict = "MALICIOUS"
        elif score >= 25:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"
    
    return min(score, 100), verdict
