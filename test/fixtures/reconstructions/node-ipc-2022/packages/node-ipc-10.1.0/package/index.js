// DEFANGED RECONSTRUCTION of node-ipc 10.1.0 library code.
// Synthetic, not the original artifact. Parsed by capdelta tests only; never
// imported, installed, or executed.
// Kept: the local socket the library opens in a runtime module.
// Omitted: everything else; no socket is opened.
const net = require("node:net");

function connect(path) {
  return net.createConnection(path);
}

module.exports = { connect };
