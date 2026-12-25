import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

// Flat 2-color geometric ShipSafe logo rasterizer (256x256 RGBA PNG, zero deps).
// Mirrors media/logo-mark.svg strictly: #0F172A slate container + #10B981 solid shield with check cutout.

const SIZE = 256;
const SUPERSAMPLE = 4;
const OUTPUT_PATH = path.resolve('media/icon.png');

const BG = [0x0f, 0x17, 0x2a]; // #0F172A
const FG = [0x10, 0xb9, 0x81]; // #10B981

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const t = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })), pngChunk('IEND', Buffer.alloc(0))]);
}

function cubic(p0, p1, p2, p3, t) {
  const u = 1 - t;
  return [
    u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1],
  ];
}

function buildShield() {
  const pts = [[12, 2.5], [4.5, 5.6], [4.5, 11.6]];
  for (let i = 1; i <= 24; i++) pts.push(cubic([4.5, 11.6], [4.5, 16.4], [7.7, 20.1], [12, 21.5], i / 24));
  for (let i = 1; i <= 24; i++) pts.push(cubic([12, 21.5], [16.3, 20.1], [19.5, 16.4], [19.5, 11.6], i / 24));
  pts.push([19.5, 5.6]);
  return pts;
}

const SHIELD = buildShield();
const CHECK = [[10.9, 15.6], [7.3, 12], [8.7, 10.6], [10.9, 12.8], [15.4, 8.3], [16.8, 9.7]];

function pointInPoly(px, py, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function insideRoundedRect(x, y, size, r) {
  const qx = Math.abs(x - size / 2) - (size / 2 - r);
  const qy = Math.abs(y - size / 2) - (size / 2 - r);
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) <= r;
}

function generate() {
  const rgba = Buffer.alloc(SIZE * SIZE * 4);
  const scale = 24 / SIZE;
  const inv = 1 / (SUPERSAMPLE * SUPERSAMPLE);

  for (let y = 0; y < SIZE; y++) {
    for (let x = 0; x < SIZE; x++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < SUPERSAMPLE; sy++) {
        const py = (y + (sy + 0.5) / SUPERSAMPLE) * scale;
        for (let sx = 0; sx < SUPERSAMPLE; sx++) {
          const px = (x + (sx + 0.5) / SUPERSAMPLE) * scale;
          if (!insideRoundedRect(px, py, 24, 4)) continue;
          const isMark = pointInPoly(px, py, SHIELD) && !pointInPoly(px, py, CHECK);
          const col = isMark ? FG : BG;
          r += col[0]; g += col[1]; b += col[2]; a += 1;
        }
      }
      const idx = (y * SIZE + x) * 4;
      if (a > 0) {
        rgba[idx] = Math.round(r / a);
        rgba[idx + 1] = Math.round(g / a);
        rgba[idx + 2] = Math.round(b / a);
        rgba[idx + 3] = Math.round(a * inv * 255);
      }
    }
  }

  const png = encodePng(SIZE, SIZE, rgba);
  fs.mkdirSync(path.dirname(OUTPUT_PATH), { recursive: true });
  fs.writeFileSync(OUTPUT_PATH, png);
  console.log(`[ShipSafe] Generated ${OUTPUT_PATH} (${SIZE}x${SIZE}, ${png.length} bytes)`);
}

generate();
