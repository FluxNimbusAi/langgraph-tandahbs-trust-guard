"""TandaHBS Trust Guard MCP bridge."""

__version__ = "3.6.5"

DEFAULT_MCP_URL = "https://fluxnimbusai.com/mcp"
DEFAULT_JWKS_URL = "https://fluxnimbusai.com/.well-known/tandahbs-issuer-keys.json"

import json
import urllib.request


def check_wallet(query, strict_quorum=False, mcp_url=DEFAULT_MCP_URL, opener=None):
    """Check wallet trust score via MCP bridge."""
    if opener is None:
        opener = urllib.request.urlopen
    
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "tandahbs_check_wallet",
            "arguments": {"query": query, "strict_quorum": strict_quorum}
        }
    }
    
    req = urllib.request.Request(
        mcp_url,
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'Accept': 'application/json'}
    )
    
    try:
        with opener(req) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            return data.get('result', {})
    except Exception as e:
        return {"error": str(e)}


def assess_counterparty(query, amount_usdc=None, pay_to=None, expected_pay_to=None,
                        service_origin=None, participant_mode="verified_human",
                        strict_quorum=False, mcp_url=DEFAULT_MCP_URL, opener=None):
    """Assess counterparty trust for a transaction."""
    if opener is None:
        opener = urllib.request.urlopen
    
    params = {
        "query": query,
        "participant_mode": participant_mode,
        "strict_quorum": strict_quorum
    }
    
    if amount_usdc is not None:
        params["amount_usdc"] = amount_usdc
    if pay_to is not None:
        params["pay_to"] = pay_to
    if expected_pay_to is not None:
        params["expected_pay_to"] = expected_pay_to
    if service_origin is not None:
        params["service_origin"] = service_origin
    
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "assess_counterparty",
            "arguments": params
        }
    }
    
    req = urllib.request.Request(
        mcp_url,
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'Accept': 'application/json'}
    )
    
    try:
        with opener(req) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            return data.get('result', {})
    except Exception as e:
        return {"error": str(e)}


def verify_issuer_jwks(jwks_url=DEFAULT_JWKS_URL, opener=None):
    """Verify issuer JWKS endpoint."""
    if opener is None:
        opener = urllib.request.urlopen
    
    req = urllib.request.Request(
        jwks_url,
        headers={'Accept': 'application/json'}
    )
    
    try:
        with opener(req) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            return {"ok": True, "jwks": data}
    except Exception as e:
        return {"ok": False, "error": str(e)}
