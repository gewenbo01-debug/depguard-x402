/**
 * 5-Chain EVM USDC/USDT Receipt Verifier + HMAC Token Issuer + Pure-Node ZIP Builder for DepGuard Kit ($19).
 */

import crypto from "node:crypto";
import { EVM_PAYMENT_CHAINS, LICENSE_SIGNING_SECRET, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildKitFiles } from "./kitFiles.js";

const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function buildZipBuffer(files = buildKitFiles(), rootDir = "depguard-supplychain-kit/") {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(`${rootDir}${file.name}`, "utf8");
    const dataBuf = Buffer.from(file.content, "utf8");
    const crc = crc32(dataBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0x5421, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0x5421, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localParts.push(local, dataBuf);
    centralParts.push(central);
    offset += local.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function getKitManifest() {
  const files = buildKitFiles();
  return {
    sku: "DEPGUARD-KIT-V1",
    priceUsd: PRICING.kitUsd,
    totalFiles: files.length,
    totalBytes: files.reduce((a, f) => a + Buffer.byteLength(f.content, "utf8"), 0),
    totalLines: files.reduce((a, f) => a + f.content.split("\n").length, 0),
    files: files.map((f) => ({
      path: f.name,
      bytes: Buffer.byteLength(f.content, "utf8"),
      lines: f.content.split("\n").length,
    })),
  };
}

export function isValidTxHash(hash) {
  return typeof hash === "string" && /^0x[0-9a-fA-F]{64}$/.test(hash.trim());
}

export function issueKitToken({ payer, chain, txHash, amountUsd }) {
  const payload = {
    sku: "DEPGUARD-KIT-V1",
    payer: String(payer || "").toLowerCase(),
    chain,
    txHash: String(txHash || "").toLowerCase(),
    amountUsd,
    issuedAt: new Date().toISOString(),
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(encoded).digest("base64url");
  return `DEPGUARD-KIT.${encoded}.${sig}`;
}

export function verifyKitToken(token) {
  if (!token || typeof token !== "string" || !token.startsWith("DEPGUARD-KIT.")) {
    return { valid: false, reason: "invalid_format" };
  }
  const parts = token.trim().split(".");
  if (parts.length !== 3) return { valid: false, reason: "invalid_segments" };
  const [, encoded, sig] = parts;
  const expected = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(encoded).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "invalid_signature" };
  }
  return { valid: true, payload: JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) };
}

function unpadAddress(topic) {
  return "0x" + String(topic || "").slice(-40).toLowerCase();
}

export async function verifyOnChainStablecoinOrder({ chain = "base", txHash, minUsd = PRICING.kitUsd }, deps = {}) {
  const fetchImpl = deps.fetchImpl || fetch;
  const chainKey = String(chain || "base").toLowerCase();
  const cfg = EVM_PAYMENT_CHAINS[chainKey];
  if (!cfg) return { ok: false, reason: "unsupported_chain" };
  if (!isValidTxHash(txHash)) return { ok: false, reason: "invalid_tx_hash" };

  const res = await fetchImpl(cfg.rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash.trim()] }),
  });
  const json = await res.json();
  const receipt = json?.result;
  if (!receipt) return { ok: false, reason: "tx_not_found" };
  if (receipt.status !== "0x1") return { ok: false, reason: "tx_failed" };

  const targetAddr = PAY_TO_ADDRESS.toLowerCase();
  for (const log of receipt.logs || []) {
    const tokenAddr = String(log.address || "").toLowerCase();
    const matchedEntry = Object.entries(cfg.tokens).find(([, t]) => t.address.toLowerCase() === tokenAddr);
    if (!matchedEntry) continue;
    const [symbol, tokenMeta] = matchedEntry;
    if ((log.topics?.[0] || "").toLowerCase() !== TRANSFER_TOPIC) continue;
    const to = unpadAddress(log.topics?.[2]);
    if (to !== targetAddr) continue;
    const rawVal = BigInt(log.data || "0x0");
    const amountUsd = Number(rawVal) / 10 ** tokenMeta.decimals;
    if (amountUsd + 1e-6 >= minUsd) {
      const payer = unpadAddress(log.topics?.[1]);
      const token = issueKitToken({ payer, chain: chainKey, txHash, amountUsd });
      return { ok: true, chain: chainKey, symbol, amountUsd, payer, token };
    }
  }
  return { ok: false, reason: "no_matching_transfer_to_payTo" };
}
