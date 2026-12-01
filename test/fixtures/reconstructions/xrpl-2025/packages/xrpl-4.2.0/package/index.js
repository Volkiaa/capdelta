// DEFANGED RECONSTRUCTION of xrpl 4.2.0 library code.
// Synthetic, not the original artifact. Parsed by capdelta tests only; never
// imported, installed, or executed.
// Kept: the cluster requests the SDK already makes in a runtime module.
// Omitted: every real cluster; the reserved .example.test host is never
// contacted and no key is derived or used.
const DEFAULT_CLUSTER = "https://s1.ripple.example.test";

async function getServerInfo() {
  const response = await fetch(DEFAULT_CLUSTER, {
    method: "POST",
    body: JSON.stringify({ method: "server_info", params: [] }),
  });
  return response.json();
}

async function deriveWallet(seed) {
  return { seed, address: "rFixtureAddress", info: await getServerInfo() };
}

module.exports = { deriveWallet, getServerInfo };
