"""CLI entry point for tandahbs-mcp."""

import sys
import json

# Handle both direct execution and module import
try:
    from . import __version__, DEFAULT_MCP_URL, check_wallet, assess_counterparty, verify_issuer_jwks
except ImportError:
    # Direct execution - add parent to path and import
    import os
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from tandahbs_trust_guard import __version__, DEFAULT_MCP_URL, check_wallet, assess_counterparty, verify_issuer_jwks


def main():
    """Main CLI entry point."""
    args = sys.argv[1:]
    
    if '--version' in args:
        print(__version__)
        sys.exit(0)
    
    if '--self-test' in args:
        result = {
            "ok": True,
            "version": __version__,
            "bridge": "stdio",
            "url": DEFAULT_MCP_URL
        }
        print(json.dumps(result))
        sys.exit(0)
    
    # Read JSON-RPC from stdin and forward
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        
        try:
            req = json.loads(line)
            method = req.get('method')
            params = req.get('params', {})
            
            if method == 'checkWallet':
                result = check_wallet(params.get('query'), 
                                     strict_quorum=params.get('strict_quorum', False))
            elif method == 'assessCounterparty':
                result = assess_counterparty(
                    params.get('query'),
                    amount_usdc=params.get('amount_usdc'),
                    pay_to=params.get('pay_to'),
                    expected_pay_to=params.get('expected_pay_to'),
                    service_origin=params.get('service_origin'),
                    participant_mode=params.get('participant_mode', 'verified_human'),
                    strict_quorum=params.get('strict_quorum', False)
                )
            elif method == 'verifyIssuerJwks':
                result = verify_issuer_jwks()
            else:
                result = {"error": f"Unknown method: {method}"}
            
            response = {
                "jsonrpc": "2.0",
                "id": req.get('id'),
                "result": result
            }
            print(json.dumps(response))
        except json.JSONDecodeError as e:
            error_response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {str(e)}"}
            }
            print(json.dumps(error_response))
        except Exception as e:
            error_response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32000, "message": f"Server error: {str(e)}"}
            }
            print(json.dumps(error_response))


if __name__ == '__main__':
    main()
