// Node shim: initSdk() fetches its .wasm via fetch(file://...) which Node's
// undici cannot do. In a browser this works natively. Shim only for Node proof.
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
const origFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input?.url ?? String(input);
  if (url.startsWith("file:")) {
    const bytes = await readFile(fileURLToPath(url));
    return new Response(bytes, { headers: { "content-type": "application/wasm" } });
  }
  return origFetch(input, init);
};

const { initSdk, createUserKeyring, getPayAddressFromKeyring, isValidPayAddress, decodePayAddress, encodePayAddress, extractUserPublicKeys, PAY_ADDRESS_BYTE_LENGTH, toUserKeyringJson, fromUserKeyringJson } = await import("@anomaorg/anoma-app-sdk");

const t0 = Date.now();
await initSdk();
console.log("initSdk: OK in", Date.now()-t0, "ms (Node fetch shim; native in browser)");

const keyring = createUserKeyring();
console.log("createUserKeyring: OK, keys =", Object.keys(keyring).join(","));

const addr = getPayAddressFromKeyring(keyring);
console.log("payAddress length:", addr.length, "prefix:", addr.slice(0,16)+"…", "suffix:", "…"+addr.slice(-8));
console.log("PAY_ADDRESS_BYTE_LENGTH:", PAY_ADDRESS_BYTE_LENGTH);
console.log("isValidPayAddress(valid):", isValidPayAddress(addr));

const i = 40;
const corrupted = addr.slice(0,i) + (addr[i]==="A"?"B":"A") + addr.slice(i+1);
console.log("isValidPayAddress(corrupted):", isValidPayAddress(corrupted));
console.log("isValidPayAddress(garbage):", isValidPayAddress("not-an-address"));
console.log("isValidPayAddress(evm 0x):", isValidPayAddress("0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"));

const decoded = decodePayAddress(addr);
console.log("decodePayAddress fields:", Object.fromEntries(Object.entries(decoded).map(([k,v])=>[k, v.length+" bytes"])));
console.log("round-trip encode(decode(addr)) === addr:", encodePayAddress(decoded) === addr);

const pubs = extractUserPublicKeys(keyring);
console.log("extractUserPublicKeys matches decode:", ["authorityPublicKey","discoveryPublicKey","encryptionPublicKey","nullifierKeyCommitment"].every(k=>Buffer.from(pubs[k]).equals(Buffer.from(decoded[k]))));

const restored = fromUserKeyringJson(toUserKeyringJson(keyring));
console.log("keyring JSON round-trip same pay address:", getPayAddressFromKeyring(restored) === addr);

const seed = new Uint8Array(32).fill(7);
const a1 = getPayAddressFromKeyring(createUserKeyring(seed));
const a2 = getPayAddressFromKeyring(createUserKeyring(seed));
console.log("seeded keyring deterministic:", a1===a2, a1.slice(0,16)+"…");
try { decodePayAddress(corrupted); console.log("decode(corrupted): no throw"); }
catch(e){ console.log("decode(corrupted) throws:", e.message); }
