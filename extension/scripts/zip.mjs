import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(rootDir, "..");
const distDir = path.join(rootDir, "dist");
const require = createRequire(import.meta.url);

function loadJSZip() {
  try {
    return require("jszip");
  } catch {
    return require(path.join(repoRoot, "node_modules", "jszip"));
  }
}

const JSZip = loadJSZip();
const target = process.argv[2] || "all";

function addDirToZip(zip, dir, base = "") {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.endsWith(".map")) continue;
    const full = path.join(dir, entry.name);
    const rel = base ? `${base}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      addDirToZip(zip, full, rel);
    } else {
      zip.file(rel, fs.readFileSync(full));
    }
  }
}

async function createArchive(browser) {
  if (!fs.existsSync(path.join(distDir, "manifest.json"))) {
    throw new Error("extension/dist/manifest.json missing. Run npm run build first.");
  }
  const zip = new JSZip();
  addDirToZip(zip, distDir);

  // Customize manifest strictly for Edge vs Firefox packaging hygiene while keeping MV3 parity
  const manifestPath = path.join(distDir, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (browser === "edge") {
    // Edge Chromium uses service_worker; remove gecko block & background.scripts to silence Chromium warnings
    delete manifest.browser_specific_settings;
    manifest.background = { service_worker: "background.js" };
  } else {
    // Firefox AMO prefers background.scripts + browser_specific_settings.gecko
    manifest.background = { scripts: ["background.js"] };
  }
  zip.file("manifest.json", JSON.stringify(manifest, null, 2));

  const buf = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE", compressionOptions: { level: 9 } });
  const outName = browser === "firefox" ? "cybershield-firefox.zip" : "cybershield-edge.zip";
  const outPath = path.join(rootDir, outName);
  fs.writeFileSync(outPath, buf);
  console.log(`[CyberShield Guard] Packaged ${outName} (${buf.length} bytes, manifest.json at root)`);
}

async function run() {
  if (target === "edge" || target === "all") await createArchive("edge");
  if (target === "firefox" || target === "all") await createArchive("firefox");
}

run().catch((err) => {
  console.error("[CyberShield Guard] Zip failed:", err);
  process.exit(1);
});
