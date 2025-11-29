# test_api_keys.py
from tool_ioc_lookup import enriched_ioc_lookup
import json

# Test avec une IP connue
result = enriched_ioc_lookup("8.8.8.8")
print(json.dumps(result, indent=2))

# Vérifie quelles sources sont actives
print("\nSources actives :")
for source in result.get('sources', {}):
    if 'error' not in result['sources'][source]:
        print(f"✓ {source}")
    else:
        print(f"✗ {source} - {result['sources'][source]['error']}")
