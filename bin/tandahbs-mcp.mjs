#!/usr/bin/env node
// Zero-dependency Node >=22 stdlib MCP stdio JSON-RPC 2.0 bridge
// Reads newline-delimited JSON-RPC from stdin, forwards POST to TANDAHBS_MCP_URL,
// writes compact single-line JSON-RPC responses to stdout.

const VERSION = '3.6.5';
const DEFAULT_URL = process.env.TANDAHBS_MCP_URL || 'https://fluxnimbusai.com/mcp';

function emit(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function emitError(id, code, message) {
  emit({ jsonrpc: '2.0', id, error: { code, message } });
}

async function forwardRequest(req) {
  const { method, params, id } = req;
  if (id === undefined) {
    // Notification, no response needed
    return;
  }
  
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    
    const resp = await fetch(DEFAULT_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      signal: controller.signal
    });
    
    clearTimeout(timeoutId);
    
    if (!resp.ok) {
      emitError(id, -32000, `HTTP ${resp.status}: ${resp.statusText}`);
      return;
    }
    
    const data = await resp.json();
    emit(data);
  } catch (err) {
    if (err.name === 'AbortError') {
      emitError(id, -32000, 'Request timeout');
    } else {
      emitError(id, -32700, `Parse error: ${err.message}`);
    }
  }
}

async function main() {
  const args = process.argv.slice(2);
  
  if (args.includes('--version')) {
    console.log(VERSION);
    process.exit(0);
  }
  
  if (args.includes('--self-test')) {
    const result = {
      ok: true,
      version: VERSION,
      bridge: 'stdio',
      url: DEFAULT_URL
    };
    console.log(JSON.stringify(result));
    process.exit(0);
  }
  
  // Read newline-delimited JSON-RPC from stdin
  let buffer = '';
  
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split('\n');
    buffer = lines.pop() || ''; // Keep incomplete line in buffer
    
    for (const line of lines) {
      if (!line.trim()) continue;
      
      try {
        const req = JSON.parse(line);
        forwardRequest(req).catch(err => {
          emitError(req.id, -32700, `Internal error: ${err.message}`);
        });
      } catch (err) {
        emitError(null, -32700, `Parse error: ${err.message}`);
      }
    }
  });
  
  process.stdin.on('end', () => {
    // Process any remaining data in buffer
    if (buffer.trim()) {
      try {
        const req = JSON.parse(buffer);
        forwardRequest(req).catch(err => {
          emitError(req.id, -32700, `Internal error: ${err.message}`);
        });
      } catch (err) {
        emitError(null, -32700, `Parse error: ${err.message}`);
      }
    }
  });
  
  process.stdin.resume();
}

main().catch(err => {
  console.error('Fatal:', err.message);
  process.exit(1);
});
