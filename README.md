# @tandabill/langgraph-tandahbs-trust-guard

[![Glama MCP Score](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau)

Standalone LangGraph trust guard for TandaHBS v3.6.4. Pure Node 22+ ESM, zero runtime dependencies, optional @langchain/langgraph peer dependency.

## Install
### Hardened HTTPS Release Tarball (v3.6.4)

For air-gapped or integrity-verified installs, use the signed release tarball:

```bash
# 1. Download the immutable v3.6.4 tarball
curl -fsSL https://github.com/FluxNimbusAi/langgraph-tandahbs-trust-guard/releases/download/v3.6.4/tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz -o tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz

# 2. Verify SHA-256 checksum
sha256sum tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz
# Expected SHA-256 (18,806 bytes): 7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4
echo "7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4  tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz" | sha256sum -c

# 3. Install from local tarball
npm install ./tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz
```

```bash
npm install github:FluxNimbusAi/langgraph-tandahbs-trust-guard
```

## Glama MCP Connector Discovery
- Live Glama Connector: https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau (12 zero-key MCP 1.1.0 tools at https://fluxnimbusai.com/mcp, including direct check_submission_status status polling).
- Tests: Run `node --test test/tool.test.mjs` (45 pass, 0 fail).

## Overview

This package provides three core components for building trust-gated LangGraph workflows:

1. **createLangGraphTandaTools**: Baseline tool manifest with 6 supported chains, 7 canonical x402 assets, 12 MCP tools, 22 challenges, and d(PoT)/d(Balance)==0 zero-balance scrubbing.

2. **createTrustGatedConditionalEdge**: Async StateGraph conditional edge that separates trust routing from authority enforcement. Calls tandahbs_check_wallet over JSON-RPC 2.0 and returns strictly "allow", "quarantine", or "require_human_gate". Fails closed to "quarantine" on invalid/missing wallet or network error. Returns "require_human_gate" when slice exceeds effective cap or standing is unverified above threshold.

3. **createTrustCheckpointReceiptNode**: Async StateGraph checkpoint governance node that validates TrustAttestationV2/v4 lease fields (canonical 7 assets, ratified Epoch-1 issuer + Torches allowlist, burned attester veto, TTL <= 300s, non-expired) and appends a deterministic SHA-256 hash-chained receipt. Never passes unverified state downstream as admissible.

## Usage

### Basic Tools Setup

```javascript
import { createLangGraphTandaTools } from "@tandabill/langgraph-tandahbs-trust-guard";

const tools = createLangGraphTandaTools();
console.log(tools.supportedChains); // [480, 8453, 1, 137, 42161, 10]
console.log(tools.canonicalAssets.length); // 7
console.log(tools.tools.length); // 12 MCP tools
```

### Trust-Gated Conditional Edge

Separates trust routing from authority enforcement:

```javascript
import { createTrustGatedConditionalEdge } from "@tandabill/langgraph-tandahbs-trust-guard";

const trustEdge = createTrustGatedConditionalEdge({
  fetchFn: globalThis.fetch,
  mcpEndpoint: "https://fluxnimbusai.com/mcp",
  sliceCap: 10000,
  standingThreshold: 0.5
});

// In your StateGraph:
// graph.addConditionalEdges("check_trust", trustEdge, {
//   allow: "process_transaction",
//   quarantine: "reject_transaction",
//   require_human_gate: "human_review_queue"
// });
```

The conditional edge:
- Calls tandahbs_check_wallet over JSON-RPC 2.0
- Checks quarantined status, score, band, and slice limits
- Returns "allow" for valid wallets within limits
- Returns "quarantine" for quarantined wallets or network errors
- Returns "require_human_gate" when slice exceeds cap or standing is unverified

### Checkpoint Receipt Node

Validates attestations and builds hash-chained receipts:

```javascript
import { createTrustCheckpointReceiptNode, verifyCheckpointReceiptChain } from "@tandabill/langgraph-tandahbs-trust-guard";

const checkpointNode = createTrustCheckpointReceiptNode();

// In your StateGraph:
// graph.addNode("validate_checkpoint", checkpointNode);

// After processing, verify the receipt chain:
const verification = verifyCheckpointReceiptChain(receipts);
if (!verification.valid) {
  throw new Error("Receipt chain tampered: " + verification.reason);
}
```

The checkpoint node:
- Validates canonical 7 assets
- Checks ratified issuers (Epoch-1 + Torches allowlist)
- Rejects burned attester prefix (0x3da1fe)
- Enforces TTL <= 300 seconds
- Verifies attestation not expired
- Builds deterministic SHA-256 hash-chained receipt
- Never passes unverified state as admissible

## Architecture

**Trust Routing vs Authority Enforcement:**

The conditional edge handles trust routing decisions (allow/quarantine/human gate) based on wallet reputation and slice limits. The checkpoint node handles authority enforcement by validating attestation legitimacy and building verifiable receipt chains. This separation ensures that trust decisions are made independently from cryptographic validation.

**Fail-Closed Design:**

Both components fail closed on errors:
- Conditional edge returns "quarantine" on network errors or missing wallet
- Checkpoint node rejects invalid attestations and never marks them admissible

**Hash-Chained Receipts:**

Each receipt includes:
- threadId, checkpointId, step
- prevReceiptSha256 (genesis uses "0".repeat(64))
- receiptSha256 (computed over canonical sorted JSON)
- policyHash, attestationDigest
- admissible flag and reason

The verifyCheckpointReceiptChain function validates genesis, sequential links, and exact SHA-256 recomputation, rejecting any tampering or reordering.

## License

MIT

## v3.6.5 Distribution

### npm (via npx)

Live immediately from GitHub (zero tarball URLs):

```bash
npx --yes --package=github:FluxNimbusAi/langgraph-tandahbs-trust-guard tandahbs-mcp
```

Once OIDC publisher is linked on npmjs.com:

```bash
npx --yes @tandabill/langgraph-tandahbs-trust-guard tandahbs-mcp
```

### pip (PyPI)

Zero dependencies:

```bash
pip install tandahbs-trust-guard
```

### Desktop Client Configuration

For Claude Desktop or Cursor, add to your MCP settings:

```json
{
  "mcpServers": {
    "tandahbs-trust-guard": {
      "command": "npx",
      "args": ["--yes", "--package=github:FluxNimbusAi/langgraph-tandahbs-trust-guard", "tandahbs-mcp"]
    }
  }
}
```

Or use the Python CLI:

```json
{
  "mcpServers": {
    "tandahbs-trust-guard": {
      "command": "python",
      "args": ["-m", "tandahbs_trust_guard.cli"]
    }
  }
}
```

## v3.6.7 Spend-Policy Hooks (Privy, Coinbase AgentKit, AWS Bedrock AgentCore)

Zero dependency spend policy helpers for agent payment gates. Every helper fails closed and returns a TandaHBS challenge header on any veto.

### ERC-8004 agent validation gate

```javascript
import { erc8004VerifyAgent } from "@tandabill/langgraph-tandahbs-trust-guard";

const judgment = erc8004VerifyAgent(
  { agentId: "agent-1", wallet: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", issuer: "0x9a59fd7274084429fa11ea5575c509a7682062b3" },
  { minFloorBp: 5000 }
);
if (!judgment.safe_to_pay) throw new Error(judgment.veto_code);
```

### ERC-8183 escrow triad settlement gate

```javascript
import { erc8183EvaluateEscrowTriad } from "@tandabill/langgraph-tandahbs-trust-guard";

const triad = erc8183EvaluateEscrowTriad({
  client: "0xaaaa...", provider: "0xbbbb...", evaluator: "0xcccc...",
  clientCommitment: "0x11", providerCommitment: "0x22", evaluatorCommitment: "0x33",
  clientCluster: "c1", providerCluster: "p1", evaluatorCluster: "e1",
  evaluatorFloorBp: 6000
});
if (!triad.safe_to_settle) throw new Error(triad.veto_code);
```

### Challenge header for unverified counterparties

```javascript
import { X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader, buildX402V2ResourceQuote } from "@tandabill/langgraph-tandahbs-trust-guard";

const quote = buildX402V2ResourceQuote();
const header = buildTandaHbsChallengeHeader({ reasonCode: "ERR_COUNTERPARTY_UNVERIFIED" });
```

Each quote prices a single call at 0.01 USDC with no TANDA conversion and est_ms 1900. Attach X_TANDAHBS_CHALLENGE_HEADER ("X-TandaHBS-Challenge") to any gated request.

## v3.6.7 Coinbase AgentKit Action Provider

```javascript
import { tandahbsActionProvider } from "@tandabill/langgraph-tandahbs-trust-guard";

const provider = tandahbsActionProvider;
provider.getName(); // "tandahbs-action-provider"
provider.supportsNetwork(8453); // true (Base)
provider.usdcToTorch0; // 0
```
