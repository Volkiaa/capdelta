// DEFANGED RECONSTRUCTION of @solana/web3.js 1.95.5 library code.
// Synthetic, not the original artifact. Parsed by capdelta tests only; never
// imported, installed, or executed.
// Kept: the RPC requests the library already makes in a runtime module.
// Omitted: every real cluster; the reserved .example.test host is never
// contacted and no transaction is signed or sent.
const RPC_URL = "https://api.mainnet-beta.solana.example.test";

async function getLatestBlockhash() {
  const response = await fetch(RPC_URL, {
    method: "POST",
    body: JSON.stringify({ method: "getLatestBlockhash", params: [] }),
  });
  return response.json();
}

async function sendTransaction(transaction) {
  const blockhash = await getLatestBlockhash();
  return fetch(RPC_URL, {
    method: "POST",
    body: JSON.stringify({
      method: "sendTransaction",
      params: [transaction, blockhash],
    }),
  });
}

module.exports = { sendTransaction };
