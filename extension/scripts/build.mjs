import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(rootDir, "..");
const require = createRequire(import.meta.url);

// Resolve esbuild from extension/node_modules or parent workspace node_modules
function loadEsbuild() {
  try {
    return require("esbuild");
  } catch {
    return require(path.join(repoRoot, "node_modules", "esbuild"));
  }
}

const esbuild = loadEsbuild();
const publicDir = path.join(rootDir, "public");
const distDir = path.join(rootDir, "dist");
const isWatch = process.argv.includes("--watch");

function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, destPath);
    } else if (!entry.name.endsWith(".map")) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function syncStaticAssets() {
  fs.rmSync(distDir, { recursive: true, force: true });
  copyDir(publicDir, distDir);
  const cssSrc = path.join(rootDir, "src", "styles", "theme.css");
  if (fs.existsSync(cssSrc)) {
    fs.copyFileSync(cssSrc, path.join(distDir, "theme.css"));
  }
}

const entries = [
  { in: "src/background/index.ts", out: "background.js" },
  { in: "src/content/handshake.ts", out: "handshake.js" },
  { in: "src/pages/blocked.ts", out: "blocked.js" },
  { in: "src/pages/scanning.ts", out: "scanning.js" },
  { in: "src/pages/popup.ts", out: "popup.js" },
  { in: "src/pages/options.ts", out: "options.js" },
];

async function run() {
  syncStaticAssets();

  const buildConfigs = entries.map((entry) => ({
    entryPoints: [path.join(rootDir, entry.in)],
    outfile: path.join(distDir, entry.out),
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["es2022"],
    sourcemap: false,
    minify: !isWatch,
    legalComments: "none",
    logLevel: "warning",
  }));

  if (isWatch) {
    for (const cfg of buildConfigs) {
      const ctx = await esbuild.context(cfg);
      await ctx.watch();
    }
    console.log("[CyberShield Guard] Watching extension sources...");
    return;
  }

  for (const cfg of buildConfigs) {
    await esbuild.build(cfg);
  }
  console.log("[CyberShield Guard] Built self-contained MV3 bundles into extension/dist/");
}

run().catch((err) => {
  console.error("[CyberShield Guard] Build failed:", err);
  process.exit(1);
});
