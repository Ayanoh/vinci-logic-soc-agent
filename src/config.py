# =============================================================================
# VINCI LOGIC SOC AGENT - CONFIGURATION
# =============================================================================
# This file loads configuration from environment variables.
# Copy .env.example to .env and fill in your API keys.
# =============================================================================

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# -----------------------------------------------------------------------------
# THREAT INTELLIGENCE API KEYS
# -----------------------------------------------------------------------------

# VirusTotal - File/IP/Domain reputation
VT_API_KEY = os.getenv('VT_API_KEY', '')

# AbuseIPDB - IP abuse reports
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')

# Shodan - Internet-wide scanning data
SHODAN_API_KEY = os.getenv('SHODAN_API_KEY', '')

# Hybrid Analysis - Malware sandbox
HYBRID_ANALYSIS_API_KEY = os.getenv('HYBRID_ANALYSIS_API_KEY', '')

# Any.Run - Interactive sandbox (optional)
ANYRUN_API_KEY = os.getenv('ANYRUN_API_KEY', '')

# PhishTank - Phishing URL database (optional)
PHISHTANK_API_KEY = os.getenv('PHISHTANK_API_KEY', '')

# Tavily - Web search API (optional)
TAVILY_API_KEY = os.getenv('TAVILY_API_KEY', '')

# -----------------------------------------------------------------------------
# AI MODEL API KEYS
# -----------------------------------------------------------------------------

# Google Gemini - Main reasoning engine
GOOGLE_API_KEY = os.getenv('GOOGLE_API_KEY', '')

# Groq - Fast inference for anonymization
GROQ_API_KEY = os.getenv('GROQ_API_KEY', '')

# -----------------------------------------------------------------------------
# THEHIVE CONFIGURATION
# -----------------------------------------------------------------------------

# TheHive instance URL
THEHIVE_URL = os.getenv('THEHIVE_URL', 'http://localhost:9000')

# TheHive API key
THEHIVE_API_KEY = os.getenv('THEHIVE_API_KEY', '')

# -----------------------------------------------------------------------------
# OPENSEARCH SIEM CONFIGURATION
# -----------------------------------------------------------------------------

# OpenSearch connection settings
OPENSEARCH_HOST = os.getenv('OPENSEARCH_HOST', 'localhost')
OPENSEARCH_PORT = int(os.getenv('OPENSEARCH_PORT', 9200))
OPENSEARCH_USER = os.getenv('OPENSEARCH_USER', '')
OPENSEARCH_PASSWORD = os.getenv('OPENSEARCH_PASSWORD', '')
OPENSEARCH_USE_SSL = os.getenv('OPENSEARCH_USE_SSL', 'false').lower() == 'true'

# -----------------------------------------------------------------------------
# SANDBOX CONFIGURATION
# -----------------------------------------------------------------------------

# Default sandbox service: 'hybrid_analysis' or 'anyrun'
SANDBOX_SERVICE = os.getenv('SANDBOX_SERVICE', 'hybrid_analysis')

# Sandbox default options
SANDBOX_DEFAULT_OPTIONS = {
    'hybrid_analysis': {
        'environment_id': '100',  # Windows 7 32-bit
        'timeout': 300,
        'wait_for_results': True
    },
    'anyrun': {
        'env_type': 'windows',
        'env_bitness': 64,
        'env_version': '10',
        'timeout': 300,
        'wait_for_results': True
    }
}

# -----------------------------------------------------------------------------
# AGENT CONFIGURATION
# -----------------------------------------------------------------------------

# Enable/Disable anonymization
ENABLE_ANONYMIZATION = os.getenv('ENABLE_ANONYMIZATION', 'true').lower() == 'true'

# Logging level
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')

# -----------------------------------------------------------------------------
# VALIDATION
# -----------------------------------------------------------------------------

def validate_config():
    """
    Validate that required configuration is present.
    Returns a list of missing required keys.
    """
    required_keys = {
        'VT_API_KEY': VT_API_KEY,
        'GOOGLE_API_KEY': GOOGLE_API_KEY,
    }
    
    optional_but_recommended = {
        'ABUSEIPDB_API_KEY': ABUSEIPDB_API_KEY,
        'SHODAN_API_KEY': SHODAN_API_KEY,
        'GROQ_API_KEY': GROQ_API_KEY,
        'THEHIVE_API_KEY': THEHIVE_API_KEY,
    }
    
    missing_required = [key for key, value in required_keys.items() if not value]
    missing_optional = [key for key, value in optional_but_recommended.items() if not value]
    
    return {
        'missing_required': missing_required,
        'missing_optional': missing_optional,
        'is_valid': len(missing_required) == 0
    }


if __name__ == "__main__":
    # Test configuration when run directly
    validation = validate_config()
    
    print("=" * 60)
    print("VINCI LOGIC SOC AGENT - Configuration Check")
    print("=" * 60)
    
    if validation['is_valid']:
        print("✅ All required configuration is present!")
    else:
        print("❌ Missing required configuration:")
        for key in validation['missing_required']:
            print(f"   - {key}")
    
    if validation['missing_optional']:
        print("\n⚠️  Missing optional (but recommended) configuration:")
        for key in validation['missing_optional']:
            print(f"   - {key}")
    
    print("=" * 60)
