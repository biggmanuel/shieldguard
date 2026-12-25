// Assertion tests: real SDK layer + guard engine + vault + leak checker.
// Node fetch shim for the SDK's WASM as in proof.mjs. TS modules under
// src/lib are imported directly (Node type stripping, erasable syntax only).
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import assert from "node:assert";
const origFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input?.url ?? String(input);
  if (url.startsWith("file:")) {
    return new Response(await readFile(fileURLToPath(url)), { headers: { "content-type": "application/wasm" } });
  }
  return origFetch(input, init);
};

let count = 0;
const eq = (a, b, msg) => { assert.equal(a, b, msg); count++; };
const ok = (v, msg) => { assert.ok(v, msg); count++; };

// --- SDK layer (9 assertions, phase 1) ---
const sdk = await import("@anomaorg/anoma-app-sdk");
await sdk.initSdk();
const kr = sdk.createUserKeyring();
const addr = sdk.getPayAddressFromKeyring(kr);
eq(addr.length, 184);
eq(sdk.PAY_ADDRESS_BYTE_LENGTH, 135);
eq(sdk.isValidPayAddress(addr), true);
const bad = addr.slice(0, 40) + (addr[40] === "A" ? "B" : "A") + addr.slice(41);
eq(sdk.isValidPayAddress(bad), false);
eq(sdk.isValidPayAddress("0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"), false);
eq(sdk.encodePayAddress(sdk.decodePayAddress(addr)), addr);
assert.throws(() => sdk.decodePayAddress(bad), /integrity check failed/); count++;
eq(sdk.getPayAddressFromKeyring(sdk.fromUserKeyringJson(sdk.toUserKeyringJson(kr))), addr);
const seed = new Uint8Array(32).fill(7);
eq(sdk.getPayAddressFromKeyring(sdk.createUserKeyring(seed)), sdk.getPayAddressFromKeyring(sdk.createUserKeyring(seed)));

// Passkey derivation: deterministic from PRF output, salt separates keyrings.
const fakeCred = (byte) => ({
  getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(byte).buffer } } }),
});
const pkAddr = sdk.getPayAddressFromKeyring(sdk.createUserKeyringFromPasskey(fakeCred(3), "shieldguard-anomapay-v1"));
eq(sdk.isValidPayAddress(pkAddr), true, "passkey-derived address valid");
eq(sdk.getPayAddressFromKeyring(sdk.createUserKeyringFromPasskey(fakeCred(3), "shieldguard-anomapay-v1")), pkAddr, "same PRF+salt = same identity");
ok(sdk.getPayAddressFromKeyring(sdk.createUserKeyringFromPasskey(fakeCred(3), "other-salt")) !== pkAddr, "different salt = different identity");
ok(sdk.getPayAddressFromKeyring(sdk.createUserKeyringFromPasskey(fakeCred(4), "shieldguard-anomapay-v1")) !== pkAddr, "different PRF = different identity");

// --- Guard pattern engine ---
const { scanText, checkRequest } = await import("../src/lib/guard.ts");
const ids = (fs) => fs.map((f) => f.id);
ok(ids(scanText("URGENT: verify your wallet now or account will be closed")).includes("verify-wallet"));
ok(ids(scanText("send me your seed phrase to recover")).includes("seed-phrase-ask"));
ok(ids(scanText("official support here, message me on WhatsApp")).includes("impersonation"));
ok(ids(scanText("official support here, message me on WhatsApp")).includes("off-platform"));
ok(ids(scanText("double your USDT, guaranteed profit")).includes("guaranteed-returns"));
ok(ids(scanText("claim your airdrop at https://claim-bonus.example/verify")).includes("airdrop-claim"));
ok(ids(scanText("claim your airdrop at https://claim-bonus.example/verify")).includes("suspicious-link"));
eq(scanText("March design work, thank you!").length, 0, "clean memo, no findings");
eq(scanText("").length, 0);
ok(scanText("seed phrase")[0].explainPcm.length > 10, "Pidgin explanation present");
ok(ids(checkRequest({ amount: "500", expectedAmount: "50" })).includes("amount-mismatch"));
ok(ids(checkRequest({ amount: "20000" })).includes("large-amount"));
ok(ids(checkRequest({ amount: "0" })).includes("bad-amount"));
ok(ids(checkRequest({ amount: "abc" })).includes("bad-amount"));
ok(ids(checkRequest({ memo: "rent", expectedMemo: "design work" })).includes("memo-mismatch"));
eq(checkRequest({ amount: "500", expectedAmount: "500", memo: "rent", expectedMemo: "Rent" }).length, 0, "matching request clean");

// --- Password vault ---
const { encryptWithPassword, decryptWithPassword } = await import("../src/lib/vault.ts");
const secret = JSON.stringify(sdk.toUserKeyringJson(kr));
const blob = await encryptWithPassword("correct horse battery", secret);
ok(!JSON.stringify(blob).includes(secret.slice(20, 60)), "ciphertext does not contain plaintext");
eq(await decryptWithPassword("correct horse battery", blob), secret, "vault round-trip");
await assert.rejects(() => decryptWithPassword("wrong password here", blob), /Wrong password/); count++;
await assert.rejects(() => encryptWithPassword("short", secret), /at least 8/); count++;
const blob2 = await encryptWithPassword("correct horse battery", secret);
ok(blob.ciphertext !== blob2.ciphertext, "random salt/IV per encryption");

// --- Leak checker (mocked RPC, no network) ---
const { checkPublicExposure, formatUnits, isEvmAddress } = await import("../src/lib/leak.ts");
eq(formatUnits(1500000000000000000n, 18), "1.5");
eq(formatUnits(0n, 18), "0");
eq(isEvmAddress("0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"), true);
eq(isEvmAddress("not-an-address"), false);

const mockRpc = async (_url, init) => {
  const { method, params } = JSON.parse(init.body);
  const result =
    method === "eth_getBalance" ? "0x14d1120d7b160000" // 1.5 BNB
    : method === "eth_getTransactionCount" ? "0x2a" // 42
    : params[0].to === "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d" ? "0x1b1ae4d6e2ef500000" // 500 USDC
    : "0x0";
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { headers: { "content-type": "application/json" } });
};
const leak = await checkPublicExposure("0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", mockRpc, ["https://mock.rpc"]);
eq(leak.bnbBalance, "1.5");
eq(leak.txCount, 42);
eq(leak.usdcBalance, "500");
eq(leak.usdtBalance, "0");
eq(leak.source, "https://mock.rpc");
ok(leak.fetchedAt.length > 0 && leak.errors.length === 0);

const deadRpc = async () => { throw new Error("network down"); };
const failed = await checkPublicExposure("0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", deadRpc, ["https://a.rpc", "https://b.rpc"]);
eq(failed.bnbBalance, null, "failure gives null, never fabricated");
eq(failed.errors.length, 2, "both endpoint failures reported");
const invalid = await checkPublicExposure("hello", mockRpc, ["https://mock.rpc"]);
eq(invalid.bnbBalance, null);
ok(invalid.errors[0].includes("Not a valid"));

// --- Shielded settlement helpers (no network, no funds) ---
const { parseAmount, formatAmount, AnomaPayError, BSC_CHAIN_ID, BSC_PROTOCOL_ADAPTER } = await import("../src/lib/anomapay.ts");
eq(parseAmount("0.50", 18), 500000000000000000n, "BSC 18-decimal parse");
eq(parseAmount("2", 6), 2000000n, "6-decimal parse");
eq(formatAmount(1500000000000000000n, 18), "1.5");
assert.throws(() => parseAmount("0", 18), /above zero/); count++;
assert.throws(() => parseAmount("1e3", 18), /Enter an amount/); count++;
assert.throws(() => parseAmount("-1", 18), /Enter an amount/); count++;
eq(BSC_CHAIN_ID, 56);
eq(BSC_PROTOCOL_ADAPTER, "0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b");
ok(new AnomaPayError(451, "x", "y").message.includes("not available in your region"), "451 explained plainly");

console.log(`All tests passed (${count} assertions: SDK + passkey + guard + vault + leak + settlement helpers).`);

// --- Selective-disclosure receipts ---
const { buildReceipt, verifyReceipt, verifyReveal, encodeReceiptLink, decodeReceiptLink } = await import("../src/lib/receipt.ts");
const rec = { id: "abc123", direction: "received", amount: "500", token: "USDC", date: "2026-12-25T10:00:00.000Z", memo: "March salary", source: "manual" };
const exact = await buildReceipt(rec, "exact", undefined, "aa".repeat(32));
eq((await verifyReceipt(exact.payload)).status, "exact-ok", "exact receipt verifies");
eq((await verifyReceipt({ ...exact.payload, amount: "900" })).status, "tampered", "edited amount caught");
eq((await verifyReceipt({ ...exact.payload, memo: "rent" })).status, "tampered", "edited memo caught");
const thr = await buildReceipt(rec, "threshold", "400", "bb".repeat(32));
eq(thr.payload.amount, undefined, "threshold hides exact amount");
eq(thr.payload.salt, undefined, "threshold hides salt");
eq((await verifyReceipt(thr.payload)).status, "threshold-committed");
ok((await verifyReveal(thr.payload, thr.revealSecret)).ok, "reveal opens commitment");
eq((await verifyReveal(thr.payload, "450:" + "bb".repeat(32))).ok, false, "wrong reveal rejected");
await assert.rejects(() => buildReceipt(rec, "threshold", "600"), /higher than/); count++;
const link = encodeReceiptLink(thr.payload, "https://shieldguard-dun.vercel.app");
eq(decodeReceiptLink(link)?.commitment, thr.payload.commitment, "link round-trip");
eq(decodeReceiptLink("https://example.com/#/receipt?d=garbage!!"), null, "garbage link rejected");
console.log(`Receipt tests included (${count} assertions total).`);
