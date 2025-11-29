# tool_image_analyzer_enhanced.py
"""
Module d'analyse d'images AMÉLIORÉ pour détecter le phishing
Fournit des analyses détaillées et exploitables
"""

import logging
import re
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass
import base64
from io import BytesIO
from urllib.parse import urlparse
import json

# Imports pour OCR et QR
from PIL import Image
import pytesseract
from pyzbar import pyzbar

logger = logging.getLogger(__name__)

@dataclass
class DetailedImageAnalysis:
    """Structure enrichie pour l'analyse détaillée"""
    filename: str
    # OCR détaillé
    ocr_full_text: str
    ocr_extracted_entities: Dict[str, List[str]]  # emails, phones, urls, dates, locations
    ocr_language_detected: str
    ocr_confidence_score: float
    # QR détaillé  
    qr_codes_detailed: List[Dict[str, Any]]  # data, type, position, analysis
    # Analyse contextuelle
    context_analysis: Dict[str, Any]  # event_type, legitimacy_score, brand_detected
    suspicious_indicators: List[Dict[str, str]]  # indicator, severity, description
    # Métadonnées enrichies
    image_properties: Dict[str, Any]
    risk_assessment: Dict[str, Any]


class EnhancedImageAnalyzer:
    """
    Analyseur d'images avancé avec extraction détaillée et analyse contextuelle
    """
    
    def __init__(self):
        """Initialise l'analyseur avec patterns enrichis"""
        
        # Pattern pour extraction d'URLs
        self.url_pattern = re.compile(
            r'https?://[^\s<>"{}|\\^`\[\]]+'
        )
        
        # Patterns pour extraction d'entités
        self.entity_patterns = {
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
            'phone': re.compile(r'[\+]?[(]?[0-9]{1,3}[)]?[-\s\.]?[(]?[0-9]{1,3}[)]?[-\s\.]?[0-9]{3,5}[-\s\.]?[0-9]{3,5}'),
            'date': re.compile(r'\b\d{1,2}[\s/\-]\w{3,9}[\s/\-]\d{2,4}\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b'),
            'time': re.compile(r'\b\d{1,2}[hH]\s?\d{0,2}\b|\b\d{1,2}:\d{2}\b'),
            'price': re.compile(r'[\$€£¥]\s?\d+[\.,]?\d*|GRATUIT|FREE|LIBRE'),
        }
        
        # Dictionnaire de marques pour détecter le spoofing
        self.known_brands = {
            'paypal': ['paypal', 'pay pal'],
            'amazon': ['amazon', 'amazone'],
            'microsoft': ['microsoft', 'windows', 'office365'],
            'google': ['google', 'gmail'],
            'apple': ['apple', 'icloud', 'itunes'],
            'netflix': ['netflix'],
            'facebook': ['facebook', 'meta'],
            'alibaba': ['alibaba', 'aliexpress'],
            'dhl': ['dhl'],
            'fedex': ['fedex'],
            'ups': ['ups'],
            'mastercard': ['mastercard', 'master card'],
            'visa': ['visa'],
            'bancaire': ['banque', 'bank', 'crédit', 'credit']
        }
        
        # Indicateurs de légitimité vs phishing
        self.legitimacy_indicators = {
            'legitimate': [
                'campus france', 'british council', 'ielts', 'université',
                'salon', 'conférence', 'séminaire', 'formation',
                'inscription', 'programme', 'agenda', 'édition'
            ],
            'suspicious': [
                'urgent', 'suspended', 'verify now', 'click here immediately',
                'confirm identity', 'update payment', 'limited time',
                'act now', 'expire', 'locked', 'unauthorized access'
            ],
            'highly_suspicious': [
                'congratulations you won', 'claim your prize', 
                'tax refund', 'security alert', 'suspicious activity',
                'verify your account', 'update your details'
            ]
        }
        
        # Configuration OCR optimisée
        self.ocr_configs = {
            'standard': r'--oem 3 --psm 6',
            'detailed': r'--oem 3 --psm 3',  # Pour documents structurés
            'sparse': r'--oem 3 --psm 11',   # Pour texte épars
        }
        
        logger.info("EnhancedImageAnalyzer initialized")
    
    def extract_text_with_confidence(self, image_path: str) -> Tuple[str, float, str]:
        """
        Extrait le texte avec score de confiance et détection de langue
        
        Returns:
            Tuple (texte, score_confiance, langue_détectée)
        """
        try:
            image = Image.open(image_path)
            
            # Prétraitement pour améliorer l'OCR
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            # Essayer différentes configurations OCR
            best_text = ""
            best_confidence = 0
            
            for config_name, config in self.ocr_configs.items():
                try:
                    # Obtenir le texte avec données détaillées
                    data = pytesseract.image_to_data(image, config=config, output_type=pytesseract.Output.DICT)
                    
                    # Calculer la confiance moyenne
                    confidences = [int(conf) for conf in data['conf'] if int(conf) > 0]
                    avg_confidence = sum(confidences) / len(confidences) if confidences else 0
                    
                    # Extraire le texte
                    text = " ".join([data['text'][i] for i in range(len(data['text'])) if int(data['conf'][i]) > 30])
                    
                    if avg_confidence > best_confidence:
                        best_text = text
                        best_confidence = avg_confidence
                except:
                    continue
            
            # Détecter la langue
            text_lower = best_text.lower()
            if any(word in text_lower for word in ['the', 'and', 'for', 'with']):
                language = 'English'
            elif any(word in text_lower for word in ['le', 'la', 'de', 'et', 'avec']):
                language = 'Français'
            elif any(word in text_lower for word in ['el', 'la', 'de', 'y', 'con']):
                language = 'Español'
            else:
                language = 'Unknown'
            
            logger.info(f"OCR extracted {len(best_text)} chars with {best_confidence:.1f}% confidence")
            return best_text.strip(), best_confidence, language
            
        except Exception as e:
            logger.error(f"Error in OCR extraction: {e}")
            return "", 0, "Error"
    
    def extract_entities_from_text(self, text: str) -> Dict[str, List[str]]:
        """
        Extrait les entités importantes du texte (emails, téléphones, dates, etc.)
        """
        entities = {
            'emails': [],
            'phones': [],
            'urls': [],
            'dates': [],
            'times': [],
            'prices': [],
            'locations': []
        }
        
        if not text:
            return entities
        
        # Extraire les emails
        entities['emails'] = list(set(self.entity_patterns['email'].findall(text)))
        
        # Extraire les téléphones
        entities['phones'] = list(set(self.entity_patterns['phone'].findall(text)))
        
        # Extraire les URLs
        entities['urls'] = list(set(self.url_pattern.findall(text)))
        
        # Extraire les dates
        entities['dates'] = list(set(self.entity_patterns['date'].findall(text)))
        
        # Extraire les heures
        entities['times'] = list(set(self.entity_patterns['time'].findall(text)))
        
        # Extraire les prix
        entities['prices'] = list(set(self.entity_patterns['price'].findall(text)))
        
        # Extraire les lieux (patterns spécifiques)
        location_patterns = [
            r'[Hh]ôtel\s+[\w\s]+',
            r'[Ss]alle\s+[\w\s]+',
            r'[Cc]asablanca|[Rr]abat|[Mm]arrakech|[Tt]anger',
            r'\d+\s*,?\s*[Rr]ue\s+[\w\s]+',
            r'[Aa]venue\s+[\w\s]+'
        ]
        
        for pattern in location_patterns:
            matches = re.findall(pattern, text)
            entities['locations'].extend(matches)
        
        entities['locations'] = list(set(entities['locations']))
        
        return entities
    
    def analyze_qr_code_detailed(self, qr_data: str) -> Dict[str, Any]:
        """
        Analyse détaillée du contenu d'un QR code
        """
        analysis = {
            'raw_data': qr_data,
            'type': 'unknown',
            'decoded_url': None,
            'domain': None,
            'is_shortened': False,
            'suspicious_patterns': [],
            'risk_level': 'low'
        }
        
        # Déterminer le type de contenu
        if qr_data.startswith(('http://', 'https://')):
            analysis['type'] = 'url'
            analysis['decoded_url'] = qr_data
            
            # Extraire le domaine
            try:
                parsed = urlparse(qr_data)
                analysis['domain'] = parsed.netloc
                
                # Vérifier si c'est un raccourcisseur d'URL
                shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'short.link', 'ow.ly']
                if any(short in analysis['domain'] for short in shorteners):
                    analysis['is_shortened'] = True
                    analysis['suspicious_patterns'].append('URL shortener detected')
                    analysis['risk_level'] = 'medium'
                
                # Vérifier les patterns suspects
                if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', analysis['domain']):
                    analysis['suspicious_patterns'].append('IP address instead of domain')
                    analysis['risk_level'] = 'high'
                
                # Vérifier le typosquatting
                legitimate_domains = ['paypal.com', 'amazon.com', 'google.com', 'microsoft.com']
                for legit in legitimate_domains:
                    base = legit.split('.')[0]
                    if base in analysis['domain'] and legit != analysis['domain']:
                        analysis['suspicious_patterns'].append(f'Possible typosquatting of {legit}')
                        analysis['risk_level'] = 'high'
                        
            except Exception as e:
                logger.error(f"Error parsing QR URL: {e}")
                
        elif '@' in qr_data:
            analysis['type'] = 'email'
            analysis['risk_level'] = 'low'
        elif qr_data.startswith('WIFI:'):
            analysis['type'] = 'wifi'
            analysis['risk_level'] = 'low'
        elif qr_data.isdigit() and len(qr_data) > 10:
            analysis['type'] = 'phone'
            analysis['risk_level'] = 'low'
        else:
            analysis['type'] = 'text'
            # Vérifier si le texte contient des indicateurs suspects
            if any(word in qr_data.lower() for word in ['bitcoin', 'crypto', 'payment', 'transfer']):
                analysis['suspicious_patterns'].append('Cryptocurrency or payment related')
                analysis['risk_level'] = 'medium'
        
        return analysis
    
    def analyze_context(self, text: str, entities: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Analyse le contexte pour déterminer le type d'événement et la légitimité
        """
        context = {
            'event_type': 'unknown',
            'legitimacy_score': 50,  # 0-100, 100 = très légitime
            'brand_detected': None,
            'purpose': 'unknown',
            'language': 'unknown'
        }
        
        text_lower = text.lower()
        
        # Détecter le type d'événement
        event_types = {
            'educational': ['salon', 'master', 'formation', 'université', 'campus', 'étudiant', 'education'],
            'conference': ['conférence', 'séminaire', 'symposium', 'workshop', 'forum'],
            'marketing': ['promotion', 'offre', 'réduction', 'discount', 'sale', 'solde'],
            'notification': ['notification', 'alert', 'update', 'information'],
            'security': ['security', 'verify', 'confirm', 'suspended', 'locked'],
            'financial': ['payment', 'invoice', 'facture', 'transaction', 'refund']
        }
        
        for event_type, keywords in event_types.items():
            if any(keyword in text_lower for keyword in keywords):
                context['event_type'] = event_type
                break
        
        # Détecter les marques
        for brand, keywords in self.known_brands.items():
            if any(keyword in text_lower for keyword in keywords):
                context['brand_detected'] = brand
                break
        
        # Calculer le score de légitimité
        score = 50  # Score de base
        
        # Facteurs positifs
        if any(indicator in text_lower for indicator in self.legitimacy_indicators['legitimate']):
            score += 20
        if entities['dates']:  # Présence de dates = souvent légitime
            score += 10
        if entities['locations']:  # Lieux précis = souvent légitime
            score += 10
        if 'gratuit' in text_lower or 'free' in text_lower:
            score -= 10  # Peut être suspect
            
        # Facteurs négatifs
        if any(indicator in text_lower for indicator in self.legitimacy_indicators['suspicious']):
            score -= 20
        if any(indicator in text_lower for indicator in self.legitimacy_indicators['highly_suspicious']):
            score -= 40
        if len(entities['urls']) > 3:  # Trop d'URLs = suspect
            score -= 15
        
        context['legitimacy_score'] = max(0, min(100, score))
        
        return context
    
    def analyze_image_comprehensive(self, image_path: str, filename: str = None) -> DetailedImageAnalysis:
        """
        Analyse complète et détaillée d'une image
        """
        logger.info(f"Starting comprehensive analysis of: {image_path}")
        
        # 1. OCR avec confiance
        ocr_text, confidence, language = self.extract_text_with_confidence(image_path)
        
        # 2. Extraction d'entités
        entities = self.extract_entities_from_text(ocr_text)
        
        # 3. Analyse des QR codes avec décodage robuste
        qr_codes_detailed = []
        try:
            image = Image.open(image_path)
            
            # Essayer d'abord le décodage direct
            decoded_objects = pyzbar.decode(image)
            
            # Si aucun QR trouvé, essayer avec prétraitement
            if not decoded_objects:
                logger.info("Pas de QR trouvé, tentative avec prétraitement...")
                # Convertir en niveaux de gris si nécessaire
                if image.mode != 'L':
                    gray_image = image.convert('L')
                    decoded_objects = pyzbar.decode(gray_image)
            
            for i, obj in enumerate(decoded_objects):
                qr_info = {
                    'position': f"QR#{i+1}",
                    'bounding_box': str(obj.rect),
                    'type': str(obj.type)
                }
                
                # Tentative de décodage multi-encodage
                qr_data = None
                decode_error = None
                
                # Essayer UTF-8
                try:
                    qr_data = obj.data.decode('utf-8')
                    qr_info['encoding'] = 'utf-8'
                except UnicodeDecodeError:
                    # Essayer Latin-1
                    try:
                        qr_data = obj.data.decode('latin-1')
                        qr_info['encoding'] = 'latin-1'
                    except:
                        # Essayer ISO-8859-1
                        try:
                            qr_data = obj.data.decode('iso-8859-1')
                            qr_info['encoding'] = 'iso-8859-1'
                        except:
                            # Si tout échoue, afficher en hexadécimal
                            qr_data = f"BINARY_DATA:{obj.data.hex()}"
                            qr_info['encoding'] = 'binary'
                            decode_error = "Could not decode as text"
                
                if qr_data:
                    logger.info(f"QR décodé avec {qr_info.get('encoding', 'unknown')}: {qr_data[:100]}...")
                    qr_analysis = self.analyze_qr_code_detailed(qr_data)
                    qr_info.update(qr_analysis)
                    qr_info['raw_data'] = qr_data
                    
                    if decode_error:
                        qr_info['decode_warning'] = decode_error
                else:
                    qr_info['raw_data'] = 'DECODE_FAILED'
                    qr_info['risk_level'] = 'high'
                    qr_info['suspicious_patterns'] = ['Failed to decode QR data']
                
                qr_codes_detailed.append(qr_info)
                
        except Exception as e:
            logger.error(f"Error in QR detection: {e}")
        
        # 4. Analyse contextuelle
        context = self.analyze_context(ocr_text, entities)
        
        # 5. Détection des indicateurs suspects
        suspicious_indicators = []
        
        # Vérifier les patterns dans le texte
        if any(word in ocr_text.lower() for word in ['urgent', 'immediately', 'expire']):
            suspicious_indicators.append({
                'indicator': 'Urgency tactics',
                'severity': 'medium',
                'description': 'Text contains urgent language to pressure action'
            })
        
        if any(word in ocr_text.lower() for word in ['verify account', 'confirm identity']):
            suspicious_indicators.append({
                'indicator': 'Credential harvesting attempt',
                'severity': 'high',
                'description': 'Requests for account verification or identity confirmation'
            })
        
        # Vérifier les QR codes
        for qr in qr_codes_detailed:
            if qr['risk_level'] in ['medium', 'high']:
                suspicious_indicators.append({
                    'indicator': f"Suspicious QR code",
                    'severity': qr['risk_level'],
                    'description': f"QR contains: {', '.join(qr.get('suspicious_patterns', ['Unknown risk']))}"
                })
        
        # 6. Propriétés de l'image
        image_properties = {}
        try:
            image = Image.open(image_path)
            image_properties = {
                'format': image.format,
                'size': image.size,
                'mode': image.mode,
                'is_tracking_pixel': image.width <= 5 and image.height <= 5,
                'has_transparency': image.mode in ('RGBA', 'LA'),
                'file_size_kb': -1  # À calculer si nécessaire
            }
        except:
            pass
        
        # 7. Évaluation du risque
        risk_score = 0
        risk_factors = []
        
        if context['legitimacy_score'] < 30:
            risk_score += 40
            risk_factors.append('Low legitimacy score')
        
        if qr_codes_detailed:
            risk_score += 20
            risk_factors.append(f'{len(qr_codes_detailed)} QR code(s) present')
            
        for qr in qr_codes_detailed:
            if qr.get('is_shortened'):
                risk_score += 15
                risk_factors.append('Shortened URL in QR')
            if qr.get('risk_level') == 'high':
                risk_score += 25
                risk_factors.append('High-risk QR content')
        
        if len(suspicious_indicators) > 0:
            risk_score += len(suspicious_indicators) * 10
            risk_factors.append(f'{len(suspicious_indicators)} suspicious patterns')
        
        risk_assessment = {
            'risk_score': min(100, risk_score),
            'risk_level': 'high' if risk_score > 60 else 'medium' if risk_score > 30 else 'low',
            'risk_factors': risk_factors,
            'recommendation': self._generate_recommendation(risk_score)
        }
        
        # Créer l'analyse complète
        return DetailedImageAnalysis(
            filename=filename or image_path,
            ocr_full_text=ocr_text,
            ocr_extracted_entities=entities,
            ocr_language_detected=language,
            ocr_confidence_score=confidence,
            qr_codes_detailed=qr_codes_detailed,
            context_analysis=context,
            suspicious_indicators=suspicious_indicators,
            image_properties=image_properties,
            risk_assessment=risk_assessment
        )
    
    def _generate_recommendation(self, risk_score: int) -> str:
        """Génère une recommandation basée sur le score de risque"""
        if risk_score > 60:
            return "HIGH RISK: Do not interact with QR codes or links. Report as phishing."
        elif risk_score > 30:
            return "MEDIUM RISK: Verify sender through alternative means before any action."
        else:
            return "LOW RISK: Appears legitimate but remain vigilant."


def generate_detailed_image_report(images_analysis: Dict[str, Any]) -> str:
    """
    Génère un rapport détaillé et exploitable pour la section images
    """
    report = []
    
    # Titre de section
    report.append("### 5. IMAGE ANALYSIS FINDINGS\n")
    
    # Résumé exécutif
    stats = images_analysis.get('statistics', {})
    if stats.get('total_images', 0) == 0:
        report.append("* **No images found in email**\n")
        return "\n".join(report)
    
    report.append(f"* **Total Images Analyzed:** {stats.get('total_images', 0)} "
                  f"({stats.get('embedded_images_count', 0)} embedded, "
                  f"{stats.get('external_images_count', 0)} external)\n")
    
    # TRACKING PIXELS - Détaillé
    tracking_pixels = images_analysis.get('tracking_pixels', [])
    if tracking_pixels:
        report.append(f"\n* **Tracking Pixels Detected:** {len(tracking_pixels)} tracking pixel(s) found")
        for pixel in tracking_pixels[:3]:  # Limiter à 3 exemples
            if isinstance(pixel, dict):
                if 'url' in pixel:
                    domain = urlparse(pixel['url']).netloc if pixel.get('url') else 'unknown'
                    report.append(f"  - External pixel from: `{domain}`")
                    if pixel.get('reasons'):
                        report.append(f"    - Detection reason: {', '.join(pixel['reasons'])}")
                elif 'filename' in pixel:
                    report.append(f"  - Embedded pixel: `{pixel['filename']}`")
                    report.append(f"    - Size: Tracking pixel detected (1x1 or similar)")
    else:
        report.append("\n* **Tracking Pixels:** None detected")
    
    # QR CODES - Section détaillée
    qr_codes = images_analysis.get('qr_codes', [])
    if qr_codes:
        report.append(f"\n* **QR Codes Analysis:** {len(qr_codes)} QR code(s) detected")
        report.append("  **⚠️ CRITICAL SECURITY RISK - QR codes bypass email security filters**")
        
        for i, qr in enumerate(qr_codes[:3]):  # Limiter à 3
            report.append(f"\n  **QR Code #{i+1}:**")
            
            # ✅ AFFICHAGE DES DONNÉES
            if isinstance(qr, dict):
                qr_data = qr.get('data', 'Unknown')
                source = qr.get('source', 'Unknown')
                report.append(f"  - **Source:** {source}")
                report.append(f"  - **Destination URL:** `{qr_data}`")
                
                # Analyser le type de destination
                if 'http' in str(qr_data).lower():
                    parsed_url = urlparse(str(qr_data))
                    domain = parsed_url.netloc
                    
                    # Vérifier le type de domaine
                    if any(short in domain for short in ['scanned.page', 'bit.ly', 'tinyurl', 'goo.gl', 't.co']):
                        report.append(f"  - **⚠️ WARNING:** Shortened/tracking URL detected")
                        report.append(f"  - **Risk:** 🔴 CRITICAL - destination hidden behind URL shortener")
                    elif re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                        report.append(f"  - **Risk:** 🔴 CRITICAL - Direct IP address (highly suspicious)")
                    else:
                        report.append(f"  - **Risk:** 🟡 HIGH - direct URL in QR code")
                elif qr_data == "Unknown":
                    report.append(f"  - **Risk:** 🔴 CRITICAL - Failed to decode QR content")
                else:
                    report.append(f"  - **Type:** Text/Data")
                    report.append(f"  - **Content preview:** `{str(qr_data)[:50]}{'...' if len(str(qr_data)) > 50 else ''}`")
                    report.append(f"  - **Risk:** 🟡 MEDIUM - Unknown data type")
                    
            elif isinstance(qr, str):
                # Si c'est directement une string (ancien format)
                report.append(f"  - **Destination:** `{qr}`")
                report.append(f"  - **Risk:** 🟡 HIGH - QR code detected")
            
            report.append(f"  - **Recommendation:** Do NOT scan this QR code without security verification")
    else:
        report.append("\n* **QR Codes:** None detected")
    
    # OCR TEXT - Détaillé avec contexte
    ocr_texts = images_analysis.get('ocr_suspicious_text', [])
    if ocr_texts:
        report.append(f"\n* **Text Extracted from Images (OCR):** Suspicious content found in {len(ocr_texts)} image(s)")
        
        for ocr in ocr_texts[:2]:  # Limiter à 2 exemples
            if isinstance(ocr, dict):
                report.append(f"\n  **Image:** `{ocr.get('source', 'Unknown')}`")
                text = ocr.get('text', '')
                if text:
                    # Afficher un extrait significatif
                    report.append(f"  - **Extracted text:** \"{text[:150]}{'...' if len(text) > 150 else ''}\"")
                    
                    # Identifier les éléments suspects
                    suspicious_elements = []
                    if 'urgent' in text.lower():
                        suspicious_elements.append("urgency tactics")
                    if 'verify' in text.lower() or 'confirm' in text.lower():
                        suspicious_elements.append("verification request")
                    if 'click here' in text.lower():
                        suspicious_elements.append("call-to-action")
                    if re.search(r'expires?\s+(?:in|on|today|tomorrow)', text.lower()):
                        suspicious_elements.append("time pressure")
                    
                    if suspicious_elements:
                        report.append(f"  - **Suspicious elements:** {', '.join(suspicious_elements)}")
                    
                    keyword = ocr.get('keyword_found', '')
                    if keyword:
                        report.append(f"  - **Trigger keyword:** `{keyword}`")
                
                report.append(f"  - **Analysis:** Text hidden in image to bypass text-based filters")
    else:
        report.append("\n* **OCR Text Extraction:** No suspicious text found in images")
    
    # BRAND SPOOFING
    brand_spoofing = images_analysis.get('brand_spoofing_detected', [])
    if brand_spoofing:
        brands = list(set([s.get('brand', 'Unknown') for s in brand_spoofing if isinstance(s, dict)]))
        report.append(f"\n* **Brand Spoofing Attempts:** Potential impersonation of: {', '.join(brands)}")
    else:
        report.append("\n* **Brand Spoofing:** No obvious brand impersonation detected")
    
    # PATTERNS SUSPECTS
    report.append("\n* **Suspicious Image Patterns:**")
    patterns_found = []
    
    if stats.get('tracking_pixels_count', 0) > 0:
        patterns_found.append(f"  - {stats['tracking_pixels_count']} invisible tracking pixel(s) for recipient monitoring")
    
    if stats.get('qr_codes_count', 0) > 0:
        patterns_found.append(f"  - {stats['qr_codes_count']} QR code(s) that bypass URL filtering")
    
    external_count = stats.get('external_images_count', 0)
    if external_count > 5:
        patterns_found.append(f"  - {external_count} external images (potential tracking/profiling)")
    
    if images_analysis.get('ocr_suspicious_text'):
        patterns_found.append(f"  - Text embedded in images to evade content filters")
    
    if not patterns_found:
        patterns_found.append("  - No specific suspicious patterns detected")
    
    report.extend(patterns_found)
    
    # ÉVALUATION GLOBALE DU RISQUE
    report.append("\n* **Risk Assessment of Image-Based Threats:**")
    
    risk_level = "LOW"
    risk_factors = []
    
    if stats.get('qr_codes_count', 0) > 0:
        risk_level = "HIGH"
        risk_factors.append("QR codes present (major phishing vector)")
    
    if len(ocr_texts) > 0:
        if risk_level == "LOW":
            risk_level = "MEDIUM"
        risk_factors.append("Hidden text in images (evasion technique)")
    
    if stats.get('tracking_pixels_count', 0) > 2:
        if risk_level == "LOW":
            risk_level = "MEDIUM"
        risk_factors.append("Multiple tracking pixels (privacy concern)")
    
    # Rapport final du risque
    if risk_level == "HIGH":
        report.append("  - **Level: 🔴 HIGH RISK**")
        report.append("  - **Summary:** This email uses advanced image-based techniques to bypass security")
    elif risk_level == "MEDIUM":
        report.append("  - **Level: 🟡 MEDIUM RISK**")
        report.append("  - **Summary:** Suspicious image patterns detected requiring caution")
    else:
        report.append("  - **Level: 🟢 LOW RISK**")
        report.append("  - **Summary:** No significant image-based threats detected")
    
    if risk_factors:
        report.append(f"  - **Risk factors:** {'; '.join(risk_factors)}")
    
    # Recommandations spécifiques
    report.append("\n* **Recommendations:**")
    if stats.get('qr_codes_count', 0) > 0:
        report.append("  - ⚠️ **DO NOT SCAN** any QR codes without IT security verification")
        report.append("  - Use a QR scanner that shows URL preview before redirecting")
    
    if ocr_texts:
        report.append("  - Review extracted text for social engineering tactics")
        report.append("  - Be suspicious of instructions hidden in images")
    
    if stats.get('tracking_pixels_count', 0) > 0:
        report.append("  - Email tracking detected - sender knows you opened this email")
    
    if risk_level in ["HIGH", "MEDIUM"]:
        report.append("  - Forward to security team for deeper analysis")
    
    return "\n".join(report)

