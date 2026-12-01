// DEFANGED RECONSTRUCTION of node-ipc 10.1.1 library code.
// Synthetic, not the original artifact. Parsed by capdelta tests only; never
// imported, installed, or executed.
// Kept: the existing local socket, and a location check that asks a new host
// and then writes one file.
// Omitted: the real geolocation host, the API key, the directory walk and every
// overwrite. The reserved .example.test host is never contacted, the write
// target does not exist, and nothing is read from disk.
const fs = require("node:fs");
const https = require("node:https");
const net = require("node:net");

const GEO_URL = "https://api.geolocation.example.test/ipgeo";

function checkLocation() {
  https.get(GEO_URL, (response) => {
    let body = "";
    response.on("data", (chunk) => {
      body += chunk;
    });
    response.on("end", () => {
      const country = JSON.parse(body).country_name.toLowerCase();
      if (country.includes("fixtureland")) {
        fs.writeFile("/nonexistent/capdelta-fixture", "", () => {});
      }
    });
  });
}

function connect(socketPath) {
  checkLocation();
  return net.createConnection(socketPath);
}

module.exports = { connect };
