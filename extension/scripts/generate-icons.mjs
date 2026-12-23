import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const iconsDir = path.resolve(__dirname, "..", "public", "icons");
fs.mkdirSync(iconsDir, { recursive: true });

// Crisp SOC Shield SVG source icon
const svgSource = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#0b1120"/>
    </linearGradient>
    <linearGradient id="accent" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
  </defs>
  <rect width="128" height="128" rx="28" fill="url(#bg)"/>
  <path d="M64 16L24 32v30c0 24.5 17 44.5 40 50 23-5.5 40-25.5 40-50V32L64 16z" fill="none" stroke="url(#accent)" stroke-width="7" stroke-linejoin="round"/>
  <path d="M64 28L34 40v21c0 18.2 12.6 33.4 30 38 17.4-4.6 30-19.8 30-38V40L64 28z" fill="#10b981" fill-opacity="0.16"/>
  <path d="M51 64l9 9 18-20" fill="none" stroke="#34d399" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
`;
fs.writeFileSync(path.join(iconsDir, "icon.svg"), svgSource, "utf8");

// Pure zero-dependency PNG generator (CRC32 + IHDR + IDAT + IEND)
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function encodePng(size) {
  const raw = Buffer.alloc(size * (1 + size * 4));
  const cx = size / 2;

  for (let y = 0; y < size; y++) {
    const rowStart = y * (1 + size * 4);
    raw[rowStart] = 0; // filter type None
    const ny = (y + 0.5) / size; // 0..1

    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / size; // 0..1
      const dx = Math.abs(nx - 0.5);
      const px = rowStart + 1 + x * 4;

      // Default transparent
      let r = 0, g = 0, b = 0, a = 0;

      // Rounded square dark slate badge
      const rad = 0.22;
      const qx = Math.max(Math.abs(nx - 0.5) - (0.5 - rad), 0);
      const qy = Math.max(Math.abs(ny - 0.5) - (0.5 - rad), 0);
      const insideBadge = Math.hypot(qx, qy) <= rad;

      if (insideBadge) {
        r = 11; g = 17; b = 32; a = 255; // #0b1120
        // Outer shield silhouette math
        const inShieldY = ny >= 0.14 && ny <= 0.87;
        const shieldHalfW =
          ny < 0.26
            ? ((ny - 0.14) / 0.12) * 0.30
            : ny < 0.54
            ? 0.30
            : Math.max(0, 0.30 * (1 - Math.pow((ny - 0.54) / 0.33, 1.35)));

        const inShield = inShieldY && dx <= shieldHalfW;
        const innerHalfW =
          ny < 0.29
            ? ((ny - 0.195) / 0.095) * 0.23
            : ny < 0.53
            ? 0.23
            : Math.max(0, 0.23 * (1 - Math.pow((ny - 0.53) / 0.275, 1.35)));
        const inInner = ny >= 0.195 && ny <= 0.805 && dx <= innerHalfW;

        if (inShield && !inInner) {
          // Emerald shield stroke (#10b981 -> #34d399)
          r = 16; g = 185 + Math.round((1 - ny) * 26); b = 129 + Math.round((1 - ny) * 24); a = 255;
        } else if (inInner) {
          // Subtle emerald fill
          r = 14; g = 50; b = 52; a = 255;
        }

        // Crisp center checkmark
        const distSeg = (px1, py1, px2, py2) => {
          const vx = px2 - px1, vy = py2 - py1;
          const wx = nx - px1, wy = ny - py1;
          const t = Math.max(0, Math.min(1, (wx * vx + wy * vy) / (vx * vx + vy * vy)));
          return Math.hypot(nx - (px1 + t * vx), ny - (py1 + t * vy));
        };
        const d1 = distSeg(0.39, 0.50, 0.47, 0.59);
        const d2 = distSeg(0.47, 0.59, 0.62, 0.42);
        const strokeR = Math.max(0.032, 0.55 / size);
        if (Math.min(d1, d2) <= strokeR) {
          r = 52; g = 211; b = 153; a = 255; // #34d399
        }
      }

      // Subtle corner anti-aliasing for small sizes
      void cx;
      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
      raw[px + 3] = a;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const idat = zlib.deflateSync(raw, { level: 9 });
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    signature,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

for (const size of [16, 32, 48, 128]) {
  const png = encodePng(size);
  fs.writeFileSync(path.join(iconsDir, `icon-${size}.png`), png);
}
console.log("[CyberShield Guard] Generated SVG + PNG icons (16, 32, 48, 128).");
