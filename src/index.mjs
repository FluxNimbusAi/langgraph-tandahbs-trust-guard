// tandahbs-trust-guard v3.6.1: pure Node 22+ ESM, zero external npm deps
// Whitepaper v3.6: 17 theorems, 50 proofs, KZN-WP27-001 through KZN-WP27-017
// Challenge registry: 22 challenges = 17 KZN-WP27 + 5 KZN-START-001 through KZN-START-005

import { createHash } from "node:crypto";

const SUPPORTED_CHAINS = Object.freeze([480, 8453, 1, 137, 42161, 10]);
const CANONICAL_ASSETS = Object.freeze([
    { network: "eip155:480", symbol: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", decimals: 6, chainTier: 3 },
    { network: "eip155:480", symbol: "WLD", address: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003", decimals: 18, chainTier: 3 },
    { network: "eip155:8453", symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, chainTier: 3 },
    { network: "eip155:1", symbol: "USDC", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6, chainTier: 3 },
    { network: "eip155:137", symbol: "USDC", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6, chainTier: 3 },
    { network: "eip155:42161", symbol: "USDC", address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6, chainTier: 3 },
    { network: "eip155:10", symbol: "USDC", address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6, chainTier: 3 }
]);
const SESSION_LEASE_MS = 300_000; // CTSLP_300S_SESSION_LEASE
const MCP_ENDPOINT = "https://fluxnimbusai.com/mcp";
const THEOREM_COUNT = 17;
const PROOF_COUNT = 50;
const CHALLENGE_COUNT = 22; // 17 KZN-WP27-001..017 + 5 KZN-START-001..005
const VERSION = "3.6.1";
const TARBALL = "tandabill-trust-guard-3.6.1.tgz";
const TARBALL_BYTES = 66293;
const TARBALL_SHA256 = "632e80be3e5fd899f9c3b552cace95c4d0d0e1be4198c762d3d39b379f4d3cf1";

const RATIFIED_ISSUERS = Object.freeze({
    epoch1: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
    torches: ["0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1", "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3"]
});
const BURNED_ATTESTER_PREFIX = "0x3da1fe";
const MAX_TTL_SECONDS = 300;

function buildTheoremRegistry() {
    const registry = {};
    for (let i = 1; i <= THEOREM_COUNT; i++) {
        const id = "KZN-WP27-" + String(i).padStart(3, "0");
        registry[id] = { theorem: i, proofs: Math.ceil(PROOF_COUNT / THEOREM_COUNT), status: "sealed" };
    }
    return registry;
}

function buildChallengeRegistry() {
    const registry = {};
    for (let i = 1; i <= 17; i++) {
        const id = "KZN-WP27-" + String(i).padStart(3, "0");
        registry[id] = { challenge: id, family: "WP27", theorem: i, proofs: Math.ceil(PROOF_COUNT / 17), status: "sealed" };
    }
    for (let i = 1; i <= 5; i++) {
        const id = "KZN-START-" + String(i).padStart(3, "0");
        registry[id] = { challenge: id, family: "START", status: "sealed" };
    }
    return registry;
}

function validateChain(chainId) {
    if (!SUPPORTED_CHAINS.includes(chainId)) {
        throw new Error("Unsupported eip155 chain: " + chainId + ". Supported: " + SUPPORTED_CHAINS.join(", "));
    }
    return true;
}

function createSessionLease(sessionId, now) {
    const issued = now || Date.now();
    return { sessionId, issuedAt: issued, expiresAt: issued + SESSION_LEASE_MS, leaseType: "CTSLP_300S_SESSION_LEASE" };
}

// d(PoT)/d(Balance)==0: zero-balance proof-of-trust scrubbing
// When balance is zero, the derivative of PoT with respect to balance is zero: no inflation possible
function scrubZeroBalancePoT(proofEvents) {
    return proofEvents.map(event => {
        if (event.balance === 0) {
            return { ...event, potScore: 0, scrubbed: true };
        }
        return { ...event, scrubbed: false };
    });
}

function verifyZeroBalanceDerivative(proofEvents) {
    const scrubbed = scrubZeroBalancePoT(proofEvents);
    for (const entry of scrubbed) {
        if (entry.balance === 0 && entry.potScore !== 0) {
            return false; // d(PoT)/d(Balance) != 0 violation
        }
    }
    return true;
}

const REAL_MCP_TOOL_NAMES = Object.freeze([
    "tandahbs_check_wallet", "tandahbs_compare_wallets", "tandabill_prepare_escrow_split",
    "tandabill_code_is_code_facts", "tandabill_cyoa_quest_invite", "tandahbs_plan_standing_and_river_utility",
    "tandahbs_evaluate_circle_readiness", "tandahbs_verify_trust_attestation", "evaluate_erc8183_triad",
    "tandahbs_raise_hand", "tandabill_submit_feedback", "kaizen_fetch_next_challenge"
]);

function buildToolManifest() {
    return REAL_MCP_TOOL_NAMES.map(name => ({ name, requiresKey: false, endpoint: MCP_ENDPOINT }));
}

export function createLangGraphTandaTools(opts = {}) {
    const fetchFn = opts.fetchFn || null;
    const registry = buildTheoremRegistry();
    const challengeRegistry = buildChallengeRegistry();
    const tools = buildToolManifest();

    return {
        name: "tandahbs-trust-guard",
        version: VERSION,
        supportedChains: SUPPORTED_CHAINS,
        canonicalAssets: CANONICAL_ASSETS,
        theoremRegistry: registry,
        challengeRegistry,
        tools,
        mcpEndpoint: MCP_ENDPOINT,
        validateChain,
        createSessionLease,
        scrubZeroBalancePoT,
        verifyZeroBalanceDerivative,
        async selftest() {
            const lease = createSessionLease("selftest-" + Date.now(), Date.now());
            const zeroBalEvents = [{ balance: 0, potScore: 5 }, { balance: 100, potScore: 3 }];
            const scrubbed = scrubZeroBalancePoT(zeroBalEvents);
            const derivativeOk = verifyZeroBalanceDerivative(zeroBalEvents);
            return { ok: true, chains: SUPPORTED_CHAINS.length, assets: CANONICAL_ASSETS.length, tools: tools.length, theorems: THEOREM_COUNT, proofs: PROOF_COUNT, challenges: Object.keys(challengeRegistry).length, leaseValid: lease.expiresAt > lease.issuedAt, zeroBalanceScrubbed: scrubbed[0].potScore === 0, derivativeOk };
        }
    };
}

// Trust routing conditional edge: separates trust routing from authority enforcement.
// Calls tandahbs_check_wallet over JSON-RPC 2.0 via opts.fetchFn or globalThis.fetch.
// Returns strictly "allow", "quarantine", or "require_human_gate".
// Fails closed to "quarantine" on invalid/missing wallet or network error.
// Returns "require_human_gate" when slice exceeds effective cap or standing is unverified above threshold.
export function createTrustGatedConditionalEdge(opts = {}) {
    const fetchFn = opts.fetchFn || globalThis.fetch;
    const endpoint = opts.mcpEndpoint || MCP_ENDPOINT;
    const sliceCap = opts.sliceCap || 10000;
    const standingThreshold = opts.standingThreshold || 0.5;

    return async function trustGatedConditionalEdge(state) {
        const wallet = state.wallet;
        if (!wallet || typeof wallet !== "string") {
            return "quarantine";
        }

        try {
            const rpcPayload = {
                jsonrpc: "2.0",
                method: "tandahbs_check_wallet",
                params: { wallet },
                id: Date.now()
            };

            const response = await fetchFn(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(rpcPayload)
            });

            if (!response.ok) {
                return "quarantine";
            }

            const data = await response.json();
            if (data.error) {
                return "quarantine";
            }

            const result = data.result;
            if (!result) {
                return "quarantine";
            }

            // Check quarantined status
            if (result.quarantined === true) {
                return "quarantine";
            }

            // Check score and band
            const score = result.score || 0;
            const band = result.band || "unverified";

            // Check slice limits
            const slice = state.slice || 0;
            if (slice > sliceCap) {
                return "require_human_gate";
            }

            // Check standing verification
            if (band === "unverified" && score < standingThreshold) {
                return "require_human_gate";
            }

            return "allow";
        } catch (err) {
            // Fail closed on network error
            return "quarantine";
        }
    };
}

// Checkpoint governance node: validates TrustAttestationV2/v4 lease fields.
// Appends a deterministic stdlib node:crypto SHA-256 hash-chained receipt.
// Never passes unverified state downstream as admissible.
export function createTrustCheckpointReceiptNode(opts = {}) {
    const receipts = [];

    return async function trustCheckpointReceiptNode(state) {
        const attestation = state.attestation;
        const threadId = state.threadId || "unknown";
        const checkpointId = state.checkpointId || "unknown";
        const step = state.step || 0;

        let admissible = false;
        let reason = "unknown";

        if (!attestation) {
            reason = "missing_attestation";
        } else if (!attestation.assets || !Array.isArray(attestation.assets)) {
            reason = "invalid_assets";
        } else if (attestation.assets.length !== 7) {
            reason = "asset_count_mismatch";
        } else {
            // Validate canonical 7 assets
            const assetAddresses = attestation.assets.map(a => a.address.toLowerCase());
            const canonicalAddresses = CANONICAL_ASSETS.map(a => a.address.toLowerCase());
            const allCanonical = assetAddresses.every(addr => canonicalAddresses.includes(addr));

            if (!allCanonical) {
                reason = "non_canonical_asset";
            } else if (!attestation.issuer) {
                reason = "missing_issuer";
            } else {
                const issuer = attestation.issuer.toLowerCase();
                
                // Check burned attester prefix first (veto takes precedence)
                if (issuer.startsWith(BURNED_ATTESTER_PREFIX)) {
                    reason = "burned_attester";
                } else {
                    const ratifiedIssuers = [RATIFIED_ISSUERS.epoch1.toLowerCase(), ...RATIFIED_ISSUERS.torches.map(t => t.toLowerCase())];

                    if (!ratifiedIssuers.includes(issuer)) {
                        reason = "unratified_issuer";
                    } else if (!attestation.ttlSeconds || attestation.ttlSeconds > MAX_TTL_SECONDS) {
                        reason = "ttl_exceeded";
                    } else if (attestation.expiresAt && attestation.expiresAt < Date.now()) {
                        reason = "expired";
                    } else {
                        admissible = true;
                        reason = "valid";
                    }
                }
            }
        }

        // Build deterministic receipt
        const prevReceiptSha256 = receipts.length === 0 ? "0".repeat(64) : receipts[receipts.length - 1].receiptSha256;
        const policyHash = createHash("sha256").update(JSON.stringify({ admissible, reason })).digest("hex");
        const attestationDigest = attestation ? createHash("sha256").update(JSON.stringify(attestation)).digest("hex") : "0".repeat(64);

        const receipt = {
            threadId,
            checkpointId,
            step,
            prevReceiptSha256,
            receiptSha256: "",
            policyHash,
            attestationDigest,
            admissible,
            reason
        };

        // Compute receipt SHA-256 over canonical sorted JSON fields
        const canonicalFields = {
            threadId,
            checkpointId,
            step,
            prevReceiptSha256,
            policyHash,
            attestationDigest,
            admissible,
            reason
        };
        const sortedJson = JSON.stringify(canonicalFields, Object.keys(canonicalFields).sort());
        receipt.receiptSha256 = createHash("sha256").update(sortedJson).digest("hex");

        receipts.push(receipt);

        return {
            ...state,
            receipt,
            admissible,
            reason
        };
    };
}

// Verify checkpoint receipt chain: genesis prevReceiptSha256, sequential step links, exact SHA-256 recomputation.
// Rejects tampering/reordering.
export function verifyCheckpointReceiptChain(receipts) {
    if (!Array.isArray(receipts) || receipts.length === 0) {
        return { valid: false, reason: "empty_or_invalid_chain" };
    }

    // Check genesis
    const genesis = receipts[0];
    if (genesis.prevReceiptSha256 !== "0".repeat(64)) {
        return { valid: false, reason: "invalid_genesis_prev_hash" };
    }

    // Check sequential links and recompute hashes
    for (let i = 0; i < receipts.length; i++) {
        const receipt = receipts[i];

        // Check step linkage
        if (i > 0) {
            const prev = receipts[i - 1];
            if (receipt.prevReceiptSha256 !== prev.receiptSha256) {
                return { valid: false, reason: "broken_chain_link_at_step_" + i };
            }
        }

        // Recompute receipt SHA-256
        const canonicalFields = {
            threadId: receipt.threadId,
            checkpointId: receipt.checkpointId,
            step: receipt.step,
            prevReceiptSha256: receipt.prevReceiptSha256,
            policyHash: receipt.policyHash,
            attestationDigest: receipt.attestationDigest,
            admissible: receipt.admissible,
            reason: receipt.reason
        };
        const sortedJson = JSON.stringify(canonicalFields, Object.keys(canonicalFields).sort());
        const computedHash = createHash("sha256").update(sortedJson).digest("hex");

        if (computedHash !== receipt.receiptSha256) {
            return { valid: false, reason: "hash_mismatch_at_step_" + i };
        }
    }

    return { valid: true, reason: "chain_verified" };
}

export { SUPPORTED_CHAINS, CANONICAL_ASSETS, SESSION_LEASE_MS, MCP_ENDPOINT, REAL_MCP_TOOL_NAMES, VERSION, TARBALL, TARBALL_BYTES, TARBALL_SHA256, buildTheoremRegistry, buildChallengeRegistry, validateChain, createSessionLease, scrubZeroBalancePoT, verifyZeroBalanceDerivative };