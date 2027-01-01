"""Tests for tandahbs_trust_guard."""

import unittest
import json
from unittest.mock import Mock, MagicMock
import sys
import os

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from tandahbs_trust_guard import (
    __version__,
    DEFAULT_MCP_URL,
    DEFAULT_JWKS_URL,
    check_wallet,
    assess_counterparty,
    verify_issuer_jwks
)


class TestTrustGuard(unittest.TestCase):
    
    def test_version(self):
        self.assertEqual(__version__, "3.6.5")
    
    def test_check_wallet_mocked(self):
        """Test check_wallet with mocked opener."""
        mock_response = Mock()
        mock_response.read.return_value = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"trust_score": 85}
        }).encode('utf-8')
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)
        
        mock_opener = Mock(return_value=mock_response)
        
        result = check_wallet("test_query", opener=mock_opener)
        
        self.assertIn('trust_score', result)
        self.assertEqual(result['trust_score'], 85)
    
    def test_assess_counterparty(self):
        """Test assess_counterparty with mocked opener."""
        mock_response = Mock()
        mock_response.read.return_value = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"approved": True}
        }).encode('utf-8')
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)
        
        mock_opener = Mock(return_value=mock_response)
        
        result = assess_counterparty(
            "test_query",
            amount_usdc=100.0,
            pay_to="0x123",
            opener=mock_opener
        )
        
        self.assertIn('approved', result)
        self.assertTrue(result['approved'])
    
    def test_verify_issuer_jwks(self):
        """Test verify_issuer_jwks with mocked opener."""
        mock_response = Mock()
        mock_response.read.return_value = json.dumps({
            "keys": [{"kid": "test", "kty": "RSA"}]
        }).encode('utf-8')
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)
        
        mock_opener = Mock(return_value=mock_response)
        
        result = verify_issuer_jwks(opener=mock_opener)
        
        self.assertTrue(result['ok'])
        self.assertIn('jwks', result)
    
    def test_default_jwks_url(self):
        """Test DEFAULT_JWKS_URL ends with correct path."""
        self.assertTrue(DEFAULT_JWKS_URL.endswith('/.well-known/tandahbs-issuer-keys.json'))
    
    def test_check_wallet_envelope(self):
        """Test check_wallet emits tools/call method."""
        mock_response = Mock()
        mock_response.read.return_value = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"trust_score": 85}
        }).encode('utf-8')
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)
        
        captured_requests = []
        def capture_opener(req):
            captured_requests.append(req)
            return mock_response
        
        check_wallet("test_query", opener=capture_opener)
        
        self.assertEqual(len(captured_requests), 1)
        req = captured_requests[0]
        body = json.loads(req.data.decode('utf-8'))
        self.assertEqual(body['method'], 'tools/call')
        self.assertEqual(body['params']['name'], 'tandahbs_check_wallet')
    
    def test_assess_counterparty_envelope(self):
        """Test assess_counterparty emits tools/call method."""
        mock_response = Mock()
        mock_response.read.return_value = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"approved": True}
        }).encode('utf-8')
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)
        
        captured_requests = []
        def capture_opener(req):
            captured_requests.append(req)
            return mock_response
        
        assess_counterparty("test_query", opener=capture_opener)
        
        self.assertEqual(len(captured_requests), 1)
        req = captured_requests[0]
        body = json.loads(req.data.decode('utf-8'))
        self.assertEqual(body['method'], 'tools/call')
        self.assertEqual(body['params']['name'], 'assess_counterparty')
    
    def test_cli_self_test(self):
        """Test CLI --self-test exits cleanly."""
        import subprocess
        
        # Get absolute path to python/src directory (relative to repo root)
        src_path = os.path.abspath(os.path.join(os.getcwd(), 'python', 'src'))
        
        # Call CLI script directly with PYTHONPATH set
        env = os.environ.copy()
        env['PYTHONPATH'] = src_path
        
        cli_script = os.path.join(src_path, 'tandahbs_trust_guard', 'cli.py')
        result = subprocess.run(
            ['python', '-B', cli_script, '--self-test'],
            capture_output=True,
            text=True,
            cwd='.',
            env=env
        )
        
        self.assertEqual(result.returncode, 0, f"stderr: {result.stderr}")
        output = json.loads(result.stdout)
        self.assertTrue(output['ok'])
        self.assertEqual(output['version'], "3.6.5")


if __name__ == '__main__':
    unittest.main()
