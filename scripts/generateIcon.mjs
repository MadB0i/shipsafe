import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

const SIZE = 128;
const SUPERSAMPLE = 4; // 4x4 grid per pixel for crisp anti-aliasing at 128px and 64px
const OUTPUT_PATH = path.resolve('media/icon.png');

/**
 * Compute unsigned 32-bit CRC32 table for PNG chunk checksums.
 */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let c = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    c = CRC_TABLE[(c ^ buffer[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBytes = Buffer.from(type, 'ascii');
  const lenBytes = Buffer.alloc(4);
  lenBytes.writeUInt32BE(data.length, 0);

  const crcInput = Buffer.concat([typeBytes, data]);
  const crcBytes = Buffer.alloc(4);
  crcBytes.writeUInt32BE(crc32(crcInput), 0);

  return Buffer.concat([lenBytes, typeBytes, data, crcBytes]);
}

function encodePngRgba(width, height, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type 0 (None)
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });

  return Buffer.concat([
    signature,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function smoothstep(edge0, edge1, x) {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

/**
 * Alpha-over blend of src (premultiplied or straight) onto dst straight RGBA [0..1].
 */
function blendOver(dstR, dstG, dstB, dstA, srcR, srcG, srcB, srcA) {
  const invA = 1 - srcA;
  const outA = srcA + dstA * invA;
  if (outA <= 1e-6) {
    return [0, 0, 0, 0];
  }
  const outR = (srcR * srcA + dstR * dstA * invA) / outA;
  const outG = (srcG * srcA + dstG * dstA * invA) / outA;
  const outB = (srcB * srcA + dstB * dstA * invA) / outA;
  return [outR, outG, outB, outA];
}

function sdRoundedBox(px, py, halfW, halfH, radius) {
  const qx = Math.abs(px) - (halfW - radius);
  const qy = Math.abs(py) - (halfH - radius);
  const ox = Math.max(qx, 0);
  const oy = Math.max(qy, 0);
  return Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - radius;
}

function distToSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const lenSq = vx * vx + vy * vy;
  const t = lenSq > 0 ? clamp01((wx * vx + wy * vy) / lenSq) : 0;
  const dx = px - (ax + vx * t);
  const dy = py - (ay + vy * t);
  return Math.hypot(dx, dy);
}

function cubicPoint(p0, p1, p2, p3, t) {
  const u = 1 - t;
  const tt = t * t;
  const uu = u * u;
  const uuu = uu * u;
  const ttt = tt * t;
  return [
    uuu * p0[0] + 3 * uu * t * p1[0] + 3 * u * tt * p2[0] + ttt * p3[0],
    uuu * p0[1] + 3 * uu * t * p1[1] + 3 * u * tt * p2[1] + ttt * p3[1],
  ];
}

function mapViewBoxPoint(vx, vy) {
  const scale = 4.55;
  return [64 + (vx - 12) * scale, 64 + (vy - 12) * scale];
}

function buildShieldPolygon() {
  const top = mapViewBoxPoint(12, 2.5);
  const leftShoulder = mapViewBoxPoint(4.75, 5.5);
  const leftCurveStart = mapViewBoxPoint(4.75, 11.25);
  const leftCtrl1 = mapViewBoxPoint(4.75, 15.95);
  const leftCtrl2 = mapViewBoxPoint(7.82, 20.15);
  const bottomTip = mapViewBoxPoint(12, 21.5);
  const rightCtrl1 = mapViewBoxPoint(16.18, 20.15);
  const rightCtrl2 = mapViewBoxPoint(19.25, 15.95);
  const rightCurveEnd = mapViewBoxPoint(19.25, 11.25);
  const rightShoulder = mapViewBoxPoint(19.25, 5.5);

  const pts = [top, leftShoulder, leftCurveStart];
  const steps = 28;
  for (let i = 1; i <= steps; i++) {
    pts.push(cubicPoint(leftCurveStart, leftCtrl1, leftCtrl2, bottomTip, i / steps));
  }
  for (let i = 1; i <= steps; i++) {
    pts.push(cubicPoint(bottomTip, rightCtrl1, rightCtrl2, rightCurveEnd, i / steps));
  }
  pts.push(rightShoulder);
  return pts;
}

const SHIELD_POLY = buildShieldPolygon();
const CHECK_P0 = mapViewBoxPoint(8.85, 12.1);
const CHECK_P1 = mapViewBoxPoint(11.0, 14.25);
const CHECK_P2 = mapViewBoxPoint(15.35, 9.75);

function signedDistanceToPolygon(px, py, poly) {
  let minDist = Infinity;
  let inside = false;
  const n = poly.length;

  for (let i = 0, j = n - 1; i < n; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];

    const d = distToSegment(px, py, xj, yj, xi, yi);
    if (d < minDist) {
      minDist = d;
    }

    const intersect =
      yi > py !== yj > py &&
      px < ((xj - xi) * (py - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) {
      inside = !inside;
    }
  }

  return inside ? -minDist : minDist;
}

// Color constants normalized [0..1]
const OBSIDIAN = [9 / 255, 9 / 255, 11 / 255]; // #09090b
const BORDER_ZINC = [39 / 255, 39 / 255, 42 / 255]; // #27272a
const SLATE_GLOW = [30 / 255, 41 / 255, 59 / 255]; // #1e293b
const EMERALD = [16 / 255, 185 / 255, 129 / 255]; // #10b981
const EMERALD_BRIGHT = [52 / 255, 211 / 255, 153 / 255]; // #34d399
const WHITE_TEXT = [244 / 255, 244 / 255, 245 / 255]; // #f4f4f5

function sampleIcon(px, py) {
  const boxDist = sdRoundedBox(px - 64, py - 64, 63, 63, 24);
  if (boxDist > 0.75) {
    return [0, 0, 0, 0];
  }

  // Outer rounded-square mask coverage
  const outerCoverage = 1 - smoothstep(-0.4, 0.4, boxDist);
  if (outerCoverage <= 0) {
    return [0, 0, 0, 0];
  }

  // Base obsidian background + subtle top slate/emerald glow
  let r = OBSIDIAN[0];
  let g = OBSIDIAN[1];
  let b = OBSIDIAN[2];

  const topSlateDist = Math.hypot(px - 64, (py - 8) * 1.15);
  const slateGlow = (1 - smoothstep(0, 76, topSlateDist)) * 0.42;
  r += (SLATE_GLOW[0] - r) * slateGlow;
  g += (SLATE_GLOW[1] - g) * slateGlow;
  b += (SLATE_GLOW[2] - b) * slateGlow;

  const topEmeraldDist = Math.hypot(px - 64, (py - 20) * 1.1);
  const emeraldGlow = (1 - smoothstep(0, 68, topEmeraldDist)) * 0.16;
  r += (EMERALD[0] - r) * emeraldGlow;
  g += (EMERALD[1] - g) * emeraldGlow;
  b += (EMERALD[2] - b) * emeraldGlow;

  let a = outerCoverage;

  // Hairline #27272a border (1.5px inside outer edge) + faint top rim sheen
  const borderCover = 1 - smoothstep(0, 0.75, Math.abs(boxDist + 0.75) - 0.55);
  if (borderCover > 0) {
    const topRimFactor = (1 - smoothstep(1, 34, py)) * 0.25;
    const br = BORDER_ZINC[0] + (WHITE_TEXT[0] - BORDER_ZINC[0]) * topRimFactor;
    const bg = BORDER_ZINC[1] + (WHITE_TEXT[1] - BORDER_ZINC[1]) * topRimFactor;
    const bb = BORDER_ZINC[2] + (WHITE_TEXT[2] - BORDER_ZINC[2]) * topRimFactor;
    [r, g, b, a] = blendOver(r, g, b, a, br, bg, bb, borderCover * outerCoverage);
  }

  // Fast bounding box check before polygon SDF
  if (px >= 24 && px <= 104 && py >= 14 && py <= 114) {
    const shieldSd = signedDistanceToPolygon(px, py, SHIELD_POLY);

    // Subtle emerald + glass tint inside shield
    if (shieldSd < 0.6) {
      const fillCover = 1 - smoothstep(-0.4, 0.4, shieldSd);
      const verticalSheen = (1 - smoothstep(22, 92, py)) * 0.08;
      const fillR = EMERALD[0] * 0.75 + WHITE_TEXT[0] * verticalSheen;
      const fillG = EMERALD[1] * 0.75 + WHITE_TEXT[1] * verticalSheen;
      const fillB = EMERALD[2] * 0.75 + WHITE_TEXT[2] * verticalSheen;
      [r, g, b, a] = blendOver(r, g, b, a, fillR, fillG, fillB, fillCover * 0.14);
    }

    // Crisp #f4f4f5 shield outline (6.4px wide)
    const shieldHalfStroke = 3.2;
    const shieldStrokeCover = 1 - smoothstep(-0.4, 0.4, Math.abs(shieldSd) - shieldHalfStroke);
    if (shieldStrokeCover > 0) {
      [r, g, b, a] = blendOver(
        r,
        g,
        b,
        a,
        WHITE_TEXT[0],
        WHITE_TEXT[1],
        WHITE_TEXT[2],
        shieldStrokeCover
      );
    }

    // Crisp #10b981 checkmark centered inside shield (7.2px wide, rounded caps/joins)
    const checkDist = Math.min(
      distToSegment(px, py, CHECK_P0[0], CHECK_P0[1], CHECK_P1[0], CHECK_P1[1]),
      distToSegment(px, py, CHECK_P1[0], CHECK_P1[1], CHECK_P2[0], CHECK_P2[1])
    );
    const checkHalfStroke = 3.6;
    const checkCover = 1 - smoothstep(-0.4, 0.4, checkDist - checkHalfStroke);
    if (checkCover > 0) {
      const highlight = (1 - smoothstep(46, 78, py)) * 0.22;
      const cr = EMERALD[0] + (EMERALD_BRIGHT[0] - EMERALD[0]) * highlight;
      const cg = EMERALD[1] + (EMERALD_BRIGHT[1] - EMERALD[1]) * highlight;
      const cb = EMERALD[2] + (EMERALD_BRIGHT[2] - EMERALD[2]) * highlight;
      [r, g, b, a] = blendOver(r, g, b, a, cr, cg, cb, checkCover);
    }
  }

  return [r, g, b, a];
}

function generateIcon() {
  const rgba = Buffer.alloc(SIZE * SIZE * 4);
  const sampleCount = SUPERSAMPLE * SUPERSAMPLE;
  const invSamples = 1 / sampleCount;

  for (let y = 0; y < SIZE; y++) {
    for (let x = 0; x < SIZE; x++) {
      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let sumA = 0;

      for (let sy = 0; sy < SUPERSAMPLE; sy++) {
        const py = y + (sy + 0.5) / SUPERSAMPLE;
        for (let sx = 0; sx < SUPERSAMPLE; sx++) {
          const px = x + (sx + 0.5) / SUPERSAMPLE;
          const [sr, sg, sb, sa] = sampleIcon(px, py);
          // Premultiply before averaging for accurate transparent edge AA
          sumR += sr * sa;
          sumG += sg * sa;
          sumB += sb * sa;
          sumA += sa;
        }
      }

      const avgA = sumA * invSamples;
      const idx = (y * SIZE + x) * 4;
      if (avgA <= 1e-6) {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
      } else {
        rgba[idx] = Math.min(255, Math.round(((sumR * invSamples) / avgA) * 255));
        rgba[idx + 1] = Math.min(255, Math.round(((sumG * invSamples) / avgA) * 255));
        rgba[idx + 2] = Math.min(255, Math.round(((sumB * invSamples) / avgA) * 255));
        rgba[idx + 3] = Math.min(255, Math.round(avgA * 255));
      }
    }
  }

  const png = encodePngRgba(SIZE, SIZE, rgba);
  fs.mkdirSync(path.dirname(OUTPUT_PATH), { recursive: true });
  fs.writeFileSync(OUTPUT_PATH, png);
  console.log(`[ShipSafe] Generated ${OUTPUT_PATH} (${SIZE}x${SIZE}, ${png.length} bytes)`);
}

generateIcon();
