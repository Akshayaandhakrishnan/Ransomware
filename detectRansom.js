const fs = require("fs");
const path = require("path");

let rules = null;

async function initializeYara() {
  if (rules) return;

  const yara = await import("@virustotal/yara-x");

  // Load YARA-X WASM manually for Node.js
  const packageRoot = path.dirname(
    require.resolve("@virustotal/yara-x/package.json")
  );

  const wasmPath = path.join(
    packageRoot,
    "pkg",
    "yara_x_js_bg.wasm"
  );

  const wasmBytes = fs.readFileSync(wasmPath);

  yara.initSync({
    module: wasmBytes
  });

  const compiler = new yara.Compiler();

  const rulePath = path.join(
    __dirname,
    "ransomeware-demo",
    "rules",
    "ransomware_rule.yar"
  );

  const ruleSource = fs.readFileSync(rulePath, "utf8");

  compiler.addSource(ruleSource);

  if (compiler.errors.length > 0) {
    throw new Error(
      compiler.errors.map((e) => e.message || String(e)).join("\n")
    );
  }

  rules = compiler.build();

  compiler.free();
}

async function scanFile(filePath) {
  await initializeYara();

  const fileBuffer = fs.readFileSync(filePath);

  const result = rules.scan(new Uint8Array(fileBuffer));

  return {
    detected: result.valid && result.matches.length > 0,

    matches: result.matches.map((match) => ({
      rule: match.identifier,
      namespace: match.namespace,
      metadata: match.metadata
    }))
  };
}

module.exports = {
  scanFile
};