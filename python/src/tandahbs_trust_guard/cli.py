"""CLI entry point for tandahbs-mcp."""

import sys
import json
import urllib.request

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
    
    # Transparent MCP JSON-RPC 2.0 stdio bridge
    import os
    mcp_url = os.environ.get('TANDAHBS_MCP_URL', DEFAULT_MCP_URL)
    
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        
        try:
            req = json.loads(line)
            
            # Skip notifications (no id field)
            if 'id' not in req or req['id'] is None:
                continue
            
            # Forward as POST to MCP URL
            data = json.dumps(req).encode('utf-8')
            request = urllib.request.Request(
                mcp_url,
                data=data,
                headers={
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                method='POST'
            )
            
            try:
                with urllib.request.urlopen(request, timeout=15) as resp:
                    response_data = json.loads(resp.read().decode('utf-8'))
                    print(json.dumps(response_data))
            except Exception as e:
                error_response = {
                    "jsonrpc": "2.0",
                    "id": req['id'],
                    "error": {"code": -32000, "message": f"Bridge error: {str(e)}"}
                }
                print(json.dumps(error_response))
        except json.JSONDecodeError as e:
            error_response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {str(e)}"}
            }
            print(json.dumps(error_response))


if __name__ == '__main__':
    main()
