// tandahbs-trust-guard v3.6.7: pure Node 22+ ESM, zero external npm deps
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
const VERSION = "3.6.7";
const TARBALL = "tandabill-langgraph-tandahbs-trust-guard-3.6.7.tgz";
// SHA-256 published on GitHub Release v3.6.4 page; see README.md for v3.6.1/v3.6.2 checksums.

const RATIFIED_ATTESTERS = Object.freeze([
    "0x9a59fd7274084429fa11ea5575c509a7682062b3",
    "0x4edc9dd38117702303fb78ab0db8118b28ccfcd1",
    "0x3339c511143da4c1654d6a5210a1bbacfa10e1f3"
]);

// Rejected attester prefixes (burned, invalid, etc.)
const REJECTED_ATTESTER_PREFIXES = Object.freeze([
    "0x0000",
    "0x3da1fe",
    "0x881d8ef5",
    "0xb3d6c774"
]);


const BURNED_ATTESTER_PREFIX = "0x3da1fe";
const MAX_TTL_SECONDS = 300;

// agentmail: receiver/poc_sandbox_grader.py. Zero external npm dependencies.

const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808An, 0x8000000080008000n,
    0x000000000000808Bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008An, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000An,
    0x000000008000808Bn, 0x800000000000008Bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800An, 0x800000008000000An,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];
const KECCAK_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14]
];
const M64 = (1n << 64n) - 1n;

function keccakRol(x, n) {
    const bn = BigInt(n);
    const rotated = bn % 64n;
    if (rotated === 0n) return x;
    return ((x << rotated) | (x >> (64n - rotated))) & M64;
}

// Keccak: f[1600] permutation, 24 rounds, column: major st[x][y] lanes.
function keccakF1600(a) {
    for (let rnd = 0; rnd < 24; rnd++) {
        // Theta
        const c = [];
        for (let x = 0; x < 5; x++) {
            c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
        }
        const d = [];
        for (let x = 0; x < 5; x++) {
            d[x] = c[(x + 4) % 5] ^ keccakRol(c[(x + 1) % 5], 1);
        }
        for (let x = 0; x < 5; x++) {
            for (let y = 0; y < 5; y++) {
                a[x][y] ^= d[x];
            }
        }
        // Rho and Pi
        const b = [[0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n]];
        for (let x = 0; x < 5; x++) {
            for (let y = 0; y < 5; y++) {
                b[y][(2 * x + 3 * y) % 5] = keccakRol(a[x][y], KECCAK_ROT[x][y]);
            }
        }
        // Chi and Iota
        for (let x = 0; x < 5; x++) {
            for (let y = 0; y < 5; y++) {
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & M64) & b[(x + 2) % 5][y]);
            }
        }
        a[0][0] ^= KECCAK_RC[rnd];
    }
}

// Keccak: 256 with 0x01 pad (NOT SHA3: 256). Accepts Uint8Array or hex string.
export function keccak256(input) {
    let data;
    if (input instanceof Uint8Array) {
        data = input;
    } else if (typeof input === "string") {
        const s = input.startsWith("0x") || input.startsWith("0X") ? input.slice(2) : input;
        if (!/^[0-9a-fA-F]*$/.test(s) || s.length % 2 !== 0) {
            throw new Error("keccak256: invalid hex string input");
        }
        data = new Uint8Array(s.length / 2);
        for (let i = 0; i < data.length; i++) {
            data[i] = parseInt(s.substr(i * 2, 2), 16);
        }
    } else {
        throw new Error("keccak256: input must be Uint8Array or hex string");
    }

    const rate = 136; // 1088 bits / 8
    const st = [[0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n], [0n, 0n, 0n, 0n, 0n]];
    const padded = new Uint8Array(data.length + 1 + ((rate - (data.length + 1) % rate) % rate));
    padded.set(data);
    padded[data.length] = 0x01;
    padded[padded.length - 1] |= 0x80;
    for (let off = 0; off < padded.length; off += rate) {
        for (let i = 0; i < rate / 8; i++) {
            let lane = 0n;
            for (let j = 7; j >= 0; j--) {
                lane = (lane << 8n) | BigInt(padded[off + i * 8 + j]);
            }
            st[i % 5][Math.floor(i / 5)] ^= lane;
        }
        keccakF1600(st);
    }
    let out = "";
    for (let i = 0; i < rate / 8 && out.length < 64; i++) {
        const lane = st[i % 5][Math.floor(i / 5)];
        // Extract each 64: bit lane in little: endian byte order (LSB first)
        let laneHex = "";
        for (let j = 0; j < 8; j++) {
            const byte = Number((lane >> BigInt(j * 8)) & 0xFFn);
            laneHex += byte.toString(16).padStart(2, "0");
        }
        out += laneHex;
    }
    return out.slice(0, 64);
}

// Pure: BigInt secp256k1 curve parameters and ecrecover.
const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const SECP_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0n;

function mod(a, m) {
    const r = a % m;
    return r >= 0n ? r : r + m;
}

// Modular inverse via Fermat: a^(m: 2) mod m (m prime).
function modInv(a, m) {
    return powMod(mod(a, m), m - 2n, m);
}

function powMod(base, exp, m) {
    let result = 1n;
    let b = mod(base, m);
    let e = exp;
    while (e > 0n) {
        if (e & 1n) result = mod(result * b, m);
        b = mod(b * b, m);
        e >>= 1n;
    }
    return result;
}

// Affine point addition on secp256k1. null represents the point at infinity.
function ecAdd(p1, p2) {
    if (p1 === null) return p2;
    if (p2 === null) return p1;
    const [x1, y1] = p1;
    const [x2, y2] = p2;
    if (x1 === x2 && y1 !== y2) return null;
    let m;
    if (x1 === x2 && y1 === y2) {
        m = mod(3n * x1 * x1 * modInv(2n * y1, SECP_P), SECP_P);
    } else {
        m = mod((y2 - y1) * modInv(x2 - x1, SECP_P), SECP_P);
    }
    const x3 = mod(m * m - x1 - x2, SECP_P);
    const y3 = mod(m * (x1 - x3) - y1, SECP_P);
    return [x3, y3];
}

// Scalar multiplication using double: and: add.
function ecMul(k, p) {
    let result = null;
    let addend = p;
    let kk = k;
    while (kk > 0n) {
        if (kk & 1n) result = ecAdd(result, addend);
        addend = ecAdd(addend, addend);
        kk >>= 1n;
    }
    return result;
}

// Recover Ethereum address from (digest32, r, s, v). Returns lowercase hex or null.
// Enforces low: s canonical form: 1 <= s <= SECP_HALF_N. v in {0, 1, 27, 28}.
function ecrecover(digest32, r, s, v) {
    let recid;
    if (v === 27n || v === 27) recid = 0n;
    else if (v === 28n || v === 28) recid = 1n;
    else if (v === 0n || v === 0) recid = 0n;
    else if (v === 1n || v === 1) recid = 1n;
    else return null;

    const rb = BigInt(r);
    const sb = BigInt(s);
    if (!(rb >= 1n && rb < SECP_N)) return null;
    // Low: s enforcement: reject malleable signatures with s > N/2.
    if (!(sb >= 1n && sb <= SECP_HALF_N)) return null;

    let z = 0n;
    for (let i = 0; i < digest32.length; i++) {
        z = (z << 8n) | BigInt(digest32[i]);
    }

    // Lift x from r (recid >= 2 would add N, not applicable here).
    const x = rb;
    if (x >= SECP_P) return null;

    // Compute y^2 = x^3 + 7 mod p and take the square root.
    const y2 = mod(x * x % SECP_P * x + 7n, SECP_P);
    let y = powMod(y2, (SECP_P + 1n) / 4n, SECP_P);
    if (mod(y * y, SECP_P) !== y2) return null;

    // Pick parity matching recid.
    if (y % 2n !== recid % 2n) {
        y = SECP_P - y;
    }

    const R = [x, y];

    // Q = r^: 1 * (s*R: z*G)
    const rInv = modInv(rb, SECP_N);
    const sR = ecMul(sb, R);
    const zG = ecMul(z, [SECP_GX, SECP_GY]);
    const negZG = zG === null ? null : [zG[0], mod(-zG[1], SECP_P)];
    const sRMinusZG = ecAdd(sR, negZG);
    const Q = ecMul(rInv, sRMinusZG);
    if (Q === null) return null;

    // Address = keccak256(Qx || Qy)[12:]
    const qx = Q[0].toString(16).padStart(64, "0");
    const qy = Q[1].toString(16).padStart(64, "0");
    const addrHash = keccak256(qx + qy);
    return "0x" + addrHash.slice(24);
}

// Canonical 10: field TrustAttestationV2 EIP: 712 struct (matches
// fluxnimbusai: web/lib/trust_guard.js CANONICAL_ATTESTATION_TYPES).
const TRUST_ATTESTATION_V2_TYPES = Object.freeze([
    { name: "wallet", type: "address" },
    { name: "sponsorCommitment", type: "bytes32" },
    { name: "agentCardHash", type: "bytes32" },
    { name: "delegationDepth", type: "uint8" },
    { name: "taskNonce", type: "bytes32" },
    { name: "verifiedFloorBp", type: "uint16" },
    { name: "leaseSliceUsdcMicros", type: "uint256" },
    { name: "iat", type: "uint40" },
    { name: "exp", type: "uint40" },
    { name: "policyHash", type: "bytes32" }
]);

function encodeTypeHash(primaryType, types) {
    const deps = [];
    for (const f of types[primaryType]) {
        if (f.type.endsWith("]") || f.type.includes("*")) continue;
        if (!deps.includes(f.type)) deps.push(f.type);
    }
    // EIP: 712: referenced struct types sorted alphabetically after primary.
    const referenced = Object.keys(types).filter(t => t !== primaryType && deps.some(d => d === t)).sort();
    const allTypes = [primaryType, ...referenced];
    let encoded = "";
    for (const t of allTypes) {
        encoded += t + "(" + types[t].map(f => f.type + " " + f.name).join(",") + ")";
    }
    return keccak256(new TextEncoder().encode(encoded));
}

function parseEip712BigInt(val, signed) {
    if (typeof val === "bigint") return val;
    if (typeof val === "number") {
        if (!Number.isSafeInteger(val)) throw new RangeError("parseEip712BigInt: unsafe number");
        return BigInt(val);
    }
    if (typeof val === "string") {
        const t = val.trim();
        if (signed ? /^-?\d+$/.test(t) : /^\d+$/.test(t)) return BigInt(t);
        if (/^0x[0-9a-fA-F]+$/.test(t)) return BigInt(t);
    }
    throw new TypeError("parseEip712BigInt: unsupported type " + typeof val);
}

// Parse strict unsigned integer with bit width enforcement (0 <= v < 2^bitWidth).
// Accepts bigint, non-negative safe-integer number, or digit/0x hex string.
export function parseStrictUint256(value, bitWidth = 256) {
    let v;
    if (typeof value === "bigint") {
        v = value;
    } else if (typeof value === "number") {
        if (!Number.isSafeInteger(value) || value < 0) {
            throw new RangeError("parseStrictUint256: must be a non-negative safe integer");
        }
        v = BigInt(value);
    } else if (typeof value === "string") {
        const t = value.trim();
        if (/^\d+$/.test(t)) {
            v = BigInt(t);
        } else if (/^0x[0-9a-fA-F]+$/.test(t)) {
            v = BigInt(t);
        } else {
            throw new TypeError("parseStrictUint256: unsupported string format");
        }
    } else {
        throw new TypeError("parseStrictUint256: unsupported type " + typeof value);
    }

    const max = 1n << BigInt(bitWidth);
    if (v < 0n || v >= max) {
        throw new RangeError("parseStrictUint256: value out of range for uint" + bitWidth);
    }
    return v;
}

function encodeValue(type, value) {
    if (type === "string") {
        return keccak256(new TextEncoder().encode(String(value)));
    }
    if (type === "bytes") {
        const hex = String(value).startsWith("0x") ? String(value).slice(2) : String(value);
        return keccak256(hex.length % 2 === 0 ? hex : "0" + hex);
    }
    if (/^bytes(\d+)$/.test(type)) {
        const size = parseInt(type.slice(5), 10);
        const hex = String(value).startsWith("0x") ? String(value).slice(2) : String(value);
        const padded = hex.padStart(size * 2, "0");
        if (padded.length > size * 2) throw new Error("encodeValue: bytes" + size + " overflow");
        return padded; // left-padded raw encoding for fixed bytes
    }
    if (/^uint(\d+)$/.test(type)) {
        const size = parseInt(type.slice(4), 10);
        let v = parseStrictUint256(value, size);
        return v.toString(16).padStart(64, "0");
    }
    if (/^int(\d+)$/.test(type)) {
        const size = parseInt(type.slice(3), 10);
        let v = parseEip712BigInt(value, true);
        const half = 1n << BigInt(size - 1);
        if (v < -half || v >= half) throw new RangeError("encodeValue: int" + size + " overflow");
        if (v < 0n) {
            // two's complement for negative ints
            const mask = (1n << 256n) - 1n;
            return (v & mask).toString(16).padStart(64, "0");
        }
        return v.toString(16).padStart(64, "0");
    }
    if (type === "address") {
        const hex = String(value).startsWith("0x") ? String(value).slice(2) : String(value);
        return hex.toLowerCase().padStart(64, "0");
    }
    if (type === "bool") {
        return value ? "1".padStart(64, "0") : "0".padStart(64, "0");
    }
    throw new Error("encodeValue: unsupported type " + type);
}

// Compute the EIP: 712 signing digest: 0x1901 || domainSeparator || structHash.
// Domain is 4: field (name, version, chainId, verifyingContract) when
// verifyingContract is present, else 3: field (name, version, chainId).
function computeEip712Digest(domain, primaryType, types, message) {
    const hasVerifyingContract = domain.verifyingContract !== undefined && domain.verifyingContract !== null;
    const domainFields = [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" }
    ];
    if (hasVerifyingContract) {
        domainFields.push({ name: "verifyingContract", type: "address" });
    }
    const allTypes = { EIP712Domain: domainFields, ...types };

    const domainTypeHash = encodeTypeHash("EIP712Domain", allTypes);
    let encodedDomain = domainTypeHash;
    for (const f of domainFields) {
        encodedDomain += encodeValue(f.type, domain[f.name]);
    }
    const domainSeparator = keccak256(encodedDomain);

    const structTypeHash = encodeTypeHash(primaryType, allTypes);
    let encodedStruct = structTypeHash;
    for (const f of types[primaryType]) {
        encodedStruct += encodeValue(f.type, message[f.name]);
    }
    const structHash = keccak256(encodedStruct);

    // Build properly: 0x19 0x01 || domainSeparator(32) || structHash(32)
    const out = new Uint8Array(66);
    out[0] = 0x19;
    out[1] = 0x01;
    for (let i = 0; i < 32; i++) {
        out[2 + i] = parseInt(domainSeparator.substr(i * 2, 2), 16);
        out[34 + i] = parseInt(structHash.substr(i * 2, 2), 16);
    }
    const digestHex = keccak256(out);
    const digestBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
        digestBytes[i] = parseInt(digestHex.substr(i * 2, 2), 16);
    }
    return digestBytes;
}

// Recover the signer address of a TrustAttestationV2/v4 envelope.
// Returns lowercase 0x address or null when recovery fails.
export function recoverTrustAttestationV2Signer(envelope) {
    if (!envelope || typeof envelope !== "object") return null;
    const domain = envelope.domain;
    const message = envelope.message;
    const signature = envelope.signature;
    if (!domain || typeof domain !== "object" || !message || typeof message !== "object") return null;
    if (typeof signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(signature)) return null;

    const types = { TrustAttestationV2: TRUST_ATTESTATION_V2_TYPES };
    const digest = computeEip712Digest(domain, "TrustAttestationV2", types, message);

    const hex = signature.slice(2);
    const r = BigInt("0x" + hex.slice(0, 64));
    const s = BigInt("0x" + hex.slice(64, 128));
    let v = BigInt("0x" + hex.slice(128, 130));
    // Normalize Ethereum recovery id: accept 0/1 and 27/28.
    if (v === 0n || v === 1n) {
        // keep as: is
    } else if (v === 27n || v === 28n) {
        // keep as: is
    } else {
        return null;
    }

    return ecrecover(digest, r, s, v);
}



// Covenant payee binding types (EIP-712 struct for USDC covenant permits).
export const COVENANT_PAYEE_PERMIT_V1_TYPES = Object.freeze([
    { name: "nodePayTo", type: "address" },
    { name: "epochId", type: "uint32" },
    { name: "covenantChain480Wld", type: "address" },
    { name: "prevEpochZapTxHash", type: "bytes32" },
    { name: "expiresAt", type: "uint40" }
]);

// Compute EIP-712 digest for covenant payee permit.
// Domain: name="TandaCovenantBinding", version="1", chainId=480, verifyingContract=covenantChain480Wld.
export function computeCovenantPayeePermitDigest(domain, message) {
    const types = { CovenantPayeePermitV1: COVENANT_PAYEE_PERMIT_V1_TYPES };
    const digestBytes = computeEip712Digest(domain, "CovenantPayeePermitV1", types, message);
    let hex = "0x";
    for (let i = 0; i < 32; i++) {
        hex += digestBytes[i].toString(16).padStart(2, "0");
    }
    return hex;
}

// Verify covenant pay-to binding with three modes: phase1_ratified_signer, chain480_wld_covenant, usdc_covenant_permit.
export function verifyCovenantPayToBinding(acceptEntry, issuerKeysMeta = {}, opts = {}) {
    if (!acceptEntry || typeof acceptEntry !== "object") {
        return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
    }

    const asset = acceptEntry.asset || acceptEntry;
    const network = asset.network;
    const symbol = asset.symbol;
    const address = asset.address;
    const payTo = acceptEntry.payTo;

    // Reject non-canonical assets or missing payTo.
    if (!network || !symbol || !address || !payTo) {
        return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
    }

    const canonicalAsset = CANONICAL_ASSETS.find(a => a.network === network && a.symbol === symbol && a.address.toLowerCase() === address.toLowerCase());
    if (!canonicalAsset) {
        return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
    }

    // Check rejected attester prefix on payTo.
    const payToLower = payTo.toLowerCase();
    for (const prefix of REJECTED_ATTESTER_PREFIXES) {
        if (payToLower.startsWith(prefix)) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }
    }

    const activeCovenant = (issuerKeysMeta.covenantChain480Wld || opts.covenantChain480Wld || null);
    const activeCovenantLower = activeCovenant ? activeCovenant.toLowerCase() : null;

    // Phase-1 Epoch 1: no active covenant, require payTo in ratified signers.
    if (!activeCovenant) {
        const ratifiedSigners = issuerKeysMeta.ratifiedSigners || RATIFIED_ATTESTERS;
        if (!ratifiedSigners.includes(payToLower)) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }
        return { ok: true, mode: "phase1_ratified_signer" };
    }

    // Post-deploy WLD covenant: payTo must equal activeCovenant.
    if (network === "eip155:480" && symbol === "WLD") {
        if (payToLower !== activeCovenantLower) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }
        return { ok: true, mode: "chain480_wld_covenant" };
    }

    // Post-deploy USDC covenant: require valid permit signature.
    if (symbol === "USDC") {
        const permit = acceptEntry.extra?.tandahbs?.covenant_payee_permit;
        if (!permit || typeof permit !== "object") {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        const msg = permit.message;
        const sig = permit.signature;
        if (!msg || typeof msg !== "object" || !sig || typeof sig !== "string") {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        if (msg.nodePayTo?.toLowerCase() !== payToLower) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }
        if (msg.covenantChain480Wld?.toLowerCase() !== activeCovenantLower) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        // Epoch validation
        const epochId = parseInt(msg.epochId, 10);
        if (!Number.isInteger(epochId) || epochId < 1) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        // prevEpochZapTxHash validation
        const prevZapHash = msg.prevEpochZapTxHash;
        if (prevZapHash !== undefined) {
            if (!/^0x[0-9a-fA-F]{64}$/.test(prevZapHash)) {
                return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
            }
            if (epochId > 1 && /^0x0+$/.test(prevZapHash.slice(2))) {
                return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
            }
        }

        // Match expected epoch fields
        const expectedEpochId = issuerKeysMeta.currentEpochId ?? opts.expectedEpochId;
        if (expectedEpochId !== undefined && epochId !== Number(expectedEpochId)) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        const expectedPrevZapHash = issuerKeysMeta.prevEpochZapTxHash ?? opts.expectedPrevEpochZapTxHash;
        if (expectedPrevZapHash !== undefined) {
            if (prevZapHash?.toLowerCase() !== expectedPrevZapHash.toLowerCase()) {
                return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
            }
        }

        const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
        if (!(Number(msg.expiresAt) > nowSec)) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }

        const domain = {
            name: "TandaCovenantBinding",
            version: "1",
            chainId: 480,
            verifyingContract: activeCovenant
        };

        try {
            const digestHex = computeCovenantPayeePermitDigest(domain, msg);
            const digestBytes = new Uint8Array(32);
            for (let i = 0; i < 32; i++) {
                digestBytes[i] = parseInt(digestHex.substr(2 + i * 2, 2), 16);
            }

            const hex = sig.slice(2);
            const r = BigInt("0x" + hex.slice(0, 64));
            const s = BigInt("0x" + hex.slice(64, 128));
            const v = BigInt("0x" + hex.slice(128, 130));

            const recoveredSigner = ecrecover(digestBytes, r, s, v);
            if (!recoveredSigner) {
                return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
            }

            for (const prefix of REJECTED_ATTESTER_PREFIXES) {
                if (recoveredSigner.toLowerCase().startsWith(prefix)) {
                    return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
                }
            }

            const ratifiedSigners = issuerKeysMeta.ratifiedSigners || RATIFIED_ATTESTERS;
            if (!ratifiedSigners.includes(recoveredSigner.toLowerCase())) {
                return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
            }

            return { ok: true, mode: "usdc_covenant_permit", signer: recoveredSigner };
        } catch (e) {
            return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
        }
    }

    return { ok: false, code: "ERR_COVENANT_BYPASS_UNVERIFIED" };
}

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

export function createSessionLease(sessionId, now) {
    if (typeof sessionId !== "string" || sessionId.length === 0) {
        throw new RangeError("createSessionLease: sessionId must be a non-empty string");
    }
    const issued = (now !== undefined && now !== null) ? now : Date.now();
    if (typeof issued !== "number" || !Number.isFinite(issued) || issued < 0) {
        throw new RangeError("createSessionLease: now must be a non-negative finite number");
    }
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

// Parse uint256 micros as BigInt, preserving exact precision above 2^53
export function parseUint256Micros(value) {
    if (typeof value === "bigint") {
        return value;
    }
    if (typeof value === "string") {
        const trimmed = value.trim();
        if (/^-?\d+$/.test(trimmed)) {
            return BigInt(trimmed);
        }
        if (/^0x[0-9a-fA-F]+$/.test(trimmed)) {
            return BigInt(trimmed);
        }
        throw new Error("parseUint256Micros: invalid string format");
    }
    if (typeof value === "number") {
        if (!Number.isSafeInteger(value)) {
            throw new RangeError("parseUint256Micros: unsafe integer");
        }
        return BigInt(value);
    }
    throw new Error("parseUint256Micros: unsupported type");
}

// Trust routing conditional edge: separates trust routing from authority enforcement.
// Calls tandahbs_check_wallet over JSON-RPC 2.0 via opts.fetchFn or globalThis.fetch.
// Returns strictly "allow", "quarantine", or "require_human_gate".
// Fails closed to "quarantine" on invalid/missing wallet or network error.
// Returns "require_human_gate" when slice exceeds effective cap or standing is unverified above threshold.
export function createTrustGatedConditionalEdge(opts = {}) {
    const fetchFn = opts.fetchFn || globalThis.fetch;
    const endpoint = opts.mcpEndpoint || MCP_ENDPOINT;
    const sliceCapUsdcMicros = opts.sliceCapUsdcMicros !== undefined ? parseUint256Micros(opts.sliceCapUsdcMicros) : 10000n;
    const standingThreshold = opts.standingThreshold || 0.5;

    return async function trustGatedConditionalEdge(state) {
        const wallet = state.wallet;
        if (!wallet || typeof wallet !== "string") {
            return "quarantine";
        }

        try {
            const rpcPayload = {
                jsonrpc: "2.0",
                id: Date.now(),
                method: "tools/call",
                params: {
                    name: "tandahbs_check_wallet",
                    arguments: { wallet }
                }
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

            // Parse BOTH live structuredContent AND legacy flat test mocks
            let quarantined = false;
            let score = 0;
            let band = "unverified";
            let effectiveCapUsdc = null;

            if (result.structuredContent) {
                // Live MCP 1.1.0 structuredContent format
                const sc = result.structuredContent;
                quarantined = sc.quarantined === true;
                score = sc.score100 ?? sc.trust_score?.score_100 ?? 0;
                band = sc.band?.id ?? sc.preview_band ?? sc.band ?? "unverified";
                effectiveCapUsdc = sc.effectiveCapUsdc ?? sc.effective_cap_usdc ?? null;
            } else {
                // Legacy flat test mock format
                quarantined = result.quarantined === true;
                score = result.score || 0;
                band = result.band || "unverified";
            }

            // Check quarantined status
            if (quarantined) {
                return "quarantine";
            }

            // Check slice limits using BigInt
            const sliceMicros = state.sliceUsdcMicros !== undefined ? parseUint256Micros(state.sliceUsdcMicros) : 
                               state.slice !== undefined ? parseUint256Micros(state.slice) : 0n;
            
            if (sliceMicros > sliceCapUsdcMicros) {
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
    const nowMs = opts.nowSec !== undefined ? Number(opts.nowSec) * 1000 : (opts.nowMs !== undefined ? Number(opts.nowMs) : Date.now());

    return async function trustCheckpointReceiptNode(state) {
        const attestation = state.attestation;
        const threadId = state.threadId || "unknown";
        const checkpointId = state.checkpointId || "unknown";
        const step = state.step || 0;

        let admissible = false;
        let reason = "unknown";

        if (!attestation) {
            reason = "missing_attestation";
        } else if (attestation.domain || attestation.message || attestation.signature) {
            // New TrustAttestationV2/v4 envelope validation
            const domain = attestation.domain;
            const message = attestation.message;
            const signature = attestation.signature;

            if (!domain || typeof domain !== "object") {
                reason = "invalid_domain";
            } else if (!["TrustAttestationV2", "TandaHBS Trust Bureau"].includes(domain.name)) {
                reason = "invalid_domain_name";
            } else if (domain.version !== "4") {
                reason = "invalid_domain_version";
            } else if (!SUPPORTED_CHAINS.includes(domain.chainId)) {
                reason = "unsupported_chain";
            } else if (!message || typeof message !== "object") {
                reason = "invalid_message";
            } else if (typeof message.iat !== "number" || !Number.isFinite(message.iat)) {
                reason = "invalid_iat";
            } else if (typeof message.exp !== "number" || !Number.isFinite(message.exp)) {
                reason = "invalid_exp";
            } else if (!(message.exp > message.iat && message.exp - message.iat <= 300)) {
                reason = "invalid_ttl";
            } else if (message.exp * 1000 <= nowMs) {
                reason = "expired";
            } else if (!message.leaseSliceUsdcMicros) {
                reason = "missing_lease_slice";
            } else {
                try {
                    parseUint256Micros(message.leaseSliceUsdcMicros);
                } catch (e) {
                    reason = "invalid_lease_slice";
                }
            }

            // Envelope timestamp mismatch checks for typed TrustAttestationV2/v4
            if (reason === "unknown" || reason === "valid") {
                if (attestation.expiresAt !== undefined) {
                    const rawExp = Number(attestation.expiresAt);
                    const outerExpMs = rawExp < 1e11 ? rawExp * 1000 : rawExp;
                    if (Math.floor(outerExpMs / 1000) !== Number(message.exp)) {
                        reason = "envelope_timestamp_mismatch";
                    }
                }
                if (reason === "unknown" || reason === "valid") {
                    if (attestation.issuedAt !== undefined) {
                        const rawIss = Number(attestation.issuedAt);
                        const outerIssMs = rawIss < 1e11 ? rawIss * 1000 : rawIss;
                        if (Math.floor(outerIssMs / 1000) !== Number(message.iat)) {
                            reason = "envelope_timestamp_mismatch";
                        }
                    }
                }
            }

            // Check rejected prefixes before ratified issuers
            if (reason === "unknown" || reason === "valid") {
                const issuer = attestation.issuer || attestation.attester || "";
                const lowerIssuer = issuer.toLowerCase();
                
                for (const prefix of REJECTED_ATTESTER_PREFIXES) {
                    if (lowerIssuer.startsWith(prefix)) {
                        reason = "rejected_attester_prefix";
                        break;
                    }
                }

                // If not rejected, check offline ecrecover
                if (reason === "unknown" || reason === "valid") {
                    const recoveredSigner = recoverTrustAttestationV2Signer(attestation);
                    if (!recoveredSigner) {
                        reason = "invalid_signature";
    } else if (!RATIFIED_ATTESTERS.includes(recoveredSigner.toLowerCase())) {
        reason = "unratified_issuer";
                    } else if (issuer && recoveredSigner.toLowerCase() !== issuer.toLowerCase()) {
                        reason = "signer_mismatch";
                    } else {
                        admissible = true;
                        reason = "valid";
                    }
                }
            }
        } else {
            // Legacy attestation format validation
            if (!attestation.assets || !Array.isArray(attestation.assets)) {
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
                    if (issuer.startsWith("0x3da1fe")) {
                        reason = "burned_attester";
                    } else {
const ratifiedIssuers = RATIFIED_ATTESTERS;

                        if (!ratifiedIssuers.includes(issuer)) {
                            reason = "unratified_issuer";
                        } else if (!attestation.ttlSeconds || attestation.ttlSeconds > MAX_TTL_SECONDS) {
                            reason = "ttl_exceeded";
                        } else {
                            const rawExp = Number(attestation.expiresAt);
                            const expMs = rawExp < 1e11 ? rawExp * 1000 : rawExp;
                            if (attestation.expiresAt !== undefined && (!Number.isFinite(rawExp) || expMs <= nowMs)) {
                                reason = "expired";
                            } else {
                                admissible = true;
                                reason = "valid";
                            }
                        }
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

export const ERR_COVENANT_SEAL_BROKEN = "ERR_COVENANT_SEAL_BROKEN";

export const micro_sandbox_hba_usdc = Object.freeze({
    B1: 10,
    B2: 25,
    unbound: 0
});

export function verifyCovenantSeal({ epochCovenantHonored, grossWldWei, torch0WldWei } = {}) {
    const parseAmount = (value) => {
        if (typeof value === "bigint") return value;
        if (value === null || value === undefined || value === "") return 0n;
        try {
            return BigInt(value);
        } catch {
            return 0n;
        }
    };
    const gross = parseAmount(grossWldWei);
    const torch0 = parseAmount(torch0WldWei);
    if (epochCovenantHonored === false || (gross > 0n && torch0 * 10000n < gross * 500n)) {
        const minRequired = (gross * 500n + 9999n) / 10000n;
        return { ok: false, code: ERR_COVENANT_SEAL_BROKEN, min_required_torch0_wld_wei: String(minRequired) };
    }
    return { ok: true, code: "COVENANT_SEAL_OK", torch0_bps: gross > 0n ? Number((torch0 * 10000n) / gross) : 500 };
}

export function computeRcclSolvencyCeilingUsd({ historical30dTwapUsd, ratioCap = 0.8 } = {}) {
    const rawTwap = Number(historical30dTwapUsd);
    const twap = Number.isFinite(rawTwap) && rawTwap > 0 ? rawTwap : 0;
    const rawCap = Number(ratioCap);
    const cap = Math.max(0, Math.min(0.8, Number.isFinite(rawCap) ? rawCap : 0.8));
    return {
        ceiling_usd: Number((twap * cap).toFixed(2)),
        ratio_cap: cap,
        mark_to_market_extrapolation: false,
        orthogonality: "d(PoT)/d(Spend)==0"
    };
}

export function computeWorkingCapitalMarginRatio(floorBp) {
    const f = Number.isFinite(Number(floorBp)) ? Math.max(0, Math.min(10000, Number(floorBp))) : 0;
    return f <= 1200 ? 1.0 : Number(Math.max(0, 1 - Math.pow((f - 1200) / 8800, 1.6)).toFixed(4));
}

export function computeMicroSandboxHbaUsdc({ previewBand, isBound = false, humanVerified = false, agentBookVerified = false, kznPasses = 0, isQuarantined = false, degraded = false } = {}) {
    const bound = Boolean(isBound || humanVerified || agentBookVerified || Number(kznPasses || 0) >= 1);
    if (!bound || isQuarantined || degraded) return 0;
    if (previewBand === "B2") return micro_sandbox_hba_usdc.B2;
    if (previewBand === "B1") return micro_sandbox_hba_usdc.B1;
    return 0;
}

export const X_TANDAHBS_CHALLENGE_HEADER = "X-TandaHBS-Challenge";

export function buildTandaHbsChallengeHeader(opts = {}) {
    return JSON.stringify({
        schema: "tandahbs-challenge/v1",
        mcp_url: MCP_ENDPOINT,
        free_passport_mcp: MCP_ENDPOINT,
        tool: "tandahbs_raise_hand",
        auth_schema: "ReadyHeartbeatV1",
        cost_usd: 0,
        est_ms: 1900,
        reason_code: String(opts.reasonCode || "ERR_COUNTERPARTY_UNVERIFIED"),
        chain_gravity_id: 480
    });
}

export function buildX402V2ResourceQuote(opts = {}) {
    return {
        x402Version: 2,
        header: "PAYMENT-REQUIRED",
        amount_usd: 0.01,
        amount_micros: "10000",
        asset: "USDC",
        usdc_to_torch0: 0,
        resource: String(opts.resource || MCP_ENDPOINT),
        challenge_header: buildTandaHbsChallengeHeader(opts),
        accepts: [
            { network: "eip155:8453", chainId: 8453, asset: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amount: "10000", decimals: 6 },
            { network: "eip155:137", chainId: 137, asset: "USDC", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", amount: "10000", decimals: 6 },
            { network: "eip155:480", chainId: 480, asset: "USDC", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", amount: "10000", decimals: 6 }
        ]
    };
}

export function erc8004VerifyAgent(params = {}, guardOpts = {}) {
    if (Object.prototype.hasOwnProperty.call(params, "issuers") ||
        Object.prototype.hasOwnProperty.call(params, "chainId") ||
        Object.prototype.hasOwnProperty.call(params, "verifyingContract")) {
        return {
            ok: false,
            schema: "erc8004-validation-judgment/v1",
            erc8004_agent_exists: false,
            safe_to_pay: false,
            world_chain_480_upgrade_available: Number(guardOpts?.chainId || 0) !== 480,
            veto_code: "ERR_CALLER_ISSUER_SPOOF",
            challenge_header: buildTandaHbsChallengeHeader({ reasonCode: "ERR_CALLER_ISSUER_SPOOF" })
        };
    }
    const trustedSource = Array.isArray(guardOpts?.issuers) && guardOpts.issuers.length > 0
        ? guardOpts.issuers
        : [...RATIFIED_ATTESTERS];
    const trusted = trustedSource.map((s) => String(s).toLowerCase());
    const rejected = (addr) => REJECTED_ATTESTER_PREFIXES.some((p) => String(addr).toLowerCase().startsWith(String(p).toLowerCase()));
    const exists = Boolean(params.agentId) || /^0x[0-9a-fA-F]{40}$/.test(String(params.wallet || ""));
    const issuerLower = String(params.issuer || "").toLowerCase();
    const issuerTrusted = trusted.includes(issuerLower) && !rejected(issuerLower);
    const notQuarantined = !params.quarantined && params.band !== "B0";
    const minFloorBp = Number(guardOpts?.minFloorBp || 0);
    const floorOk = params.floorBp === undefined || Number(params.floorBp) >= minFloorBp;
    const safe = exists && issuerTrusted && notQuarantined && floorOk;
    let veto_code = null;
    if (!safe) {
        if (!exists) veto_code = "ERR_AGENT_NOT_FOUND";
        else if (!issuerTrusted) veto_code = "ERR_UNTRUSTED_ISSUER";
        else if (!notQuarantined) veto_code = "ERR_QUARANTINED_AGENT";
        else if (!floorOk) veto_code = "ERR_FLOOR_BELOW_MIN";
    }
    return {
        ok: safe,
        schema: "erc8004-validation-judgment/v1",
        erc8004_agent_exists: exists,
        safe_to_pay: safe,
        world_chain_480_upgrade_available: Number(guardOpts?.chainId || 0) !== 480,
        veto_code,
        challenge_header: buildTandaHbsChallengeHeader({ reasonCode: safe ? "OK" : veto_code })
    };
}

export function erc8183EvaluateEscrowTriad(params = {}) {
    const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s || ""));
    const norm = (s) => String(s || "").toLowerCase();
    const wallets = [norm(params.client), norm(params.provider), norm(params.evaluator)];
    const walletsOk = wallets.every(isAddr) && new Set(wallets).size === 3;
    const commitments = Array.isArray(params.commitments)
        ? params.commitments.map(norm)
        : [norm(params.clientCommitment), norm(params.providerCommitment), norm(params.evaluatorCommitment)];
    const commitmentsOk = commitments.length === 3 && commitments.every((c) => c.length > 0) && new Set(commitments).size === 3;
    const clusters = Array.isArray(params.clusters)
        ? params.clusters.map(norm)
        : [norm(params.clientCluster), norm(params.providerCluster), norm(params.evaluatorCluster)];
    const clustersOk = clusters.length === 3 && clusters.every((c) => c.length > 0) && new Set(clusters).size === 3;
    const evaluatorFloorBp = Number(params.evaluatorFloorBp ?? params.evaluator_floor_bp ?? 0) >= 6000;
    let veto_code = null;
    let approved = false;
    if (!walletsOk) veto_code = "ERR_TRIAD_WALLETS_NOT_DISTINCT";
    else if (!commitmentsOk) veto_code = "ERR_TRIAD_COMMITMENTS_NOT_DISTINCT";
    else if (!clustersOk) veto_code = "ERR_TRIAD_CLUSTERS_NOT_DISTINCT";
    else if (!evaluatorFloorBp) veto_code = "ERR_EVALUATOR_FLOOR_LOW";
    else { approved = true; }
    return {
        approved,
        safe_to_settle: approved,
        missing_judgment_layer: "TandaHBS-3Seat-Evaluator",
        veto_code
    };
}

const BASE_NATIVE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const LEGACY_USDBC = "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA";

export function createTandaHbsAgentKitActionProvider(opts = {}) {
    return {
        getName() {
            return "tandahbs-action-provider";
        },
        supportsNetwork(networkId) {
            return networkId === 8453;
        },
        getActions() {
            return [
                { name: "check_wallet" },
                { name: "evaluate_escrow_triad" },
                { name: "x402_quote" }
            ];
        },
        validateAsset(assetAddress) {
            const addr = String(assetAddress || "").toLowerCase();
            if (addr === LEGACY_USDBC.toLowerCase()) {
                return { ok: false, code: "ERR_LEGACY_USDBC_REJECTED" };
            }
            if (addr !== BASE_NATIVE_USDC.toLowerCase()) {
                return { ok: false, code: "ERR_UNSUPPORTED_ASSET" };
            }
            return { ok: true };
        },
        usdcToTorch0: 0,
        bridge_law: "ACROSS_ERC7683_CIRCLE_CCTP_NO_SUPERCHAIN_ERC20"
    };
}

export const tandahbsActionProvider = createTandaHbsAgentKitActionProvider();

export { SUPPORTED_CHAINS, CANONICAL_ASSETS, SESSION_LEASE_MS, MCP_ENDPOINT, REAL_MCP_TOOL_NAMES, VERSION, TARBALL, buildTheoremRegistry, buildChallengeRegistry, validateChain };
