// Pure ISO/IEC 18004 Byte-Mode QR Code SVG Renderer (Strict CSP, Air-Gapped, Zero Dependencies).
// Supports Versions 1-14 (ECC Level L, up to 458 UTF-8 bytes — covers WireGuard client .conf payloads).

interface QrVersionSpec {
  version: number;
  dataCodewords: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
  align: number[];
}

const QR_LEVEL_L_SPECS: QrVersionSpec[] = [
  { version: 1, dataCodewords: 19, ecPerBlock: 7, g1Blocks: 1, g1Data: 19, g2Blocks: 0, g2Data: 0, align: [] },
  { version: 2, dataCodewords: 34, ecPerBlock: 10, g1Blocks: 1, g1Data: 34, g2Blocks: 0, g2Data: 0, align: [6, 18] },
  { version: 3, dataCodewords: 55, ecPerBlock: 15, g1Blocks: 1, g1Data: 55, g2Blocks: 0, g2Data: 0, align: [6, 22] },
  { version: 4, dataCodewords: 80, ecPerBlock: 20, g1Blocks: 1, g1Data: 80, g2Blocks: 0, g2Data: 0, align: [6, 26] },
  { version: 5, dataCodewords: 108, ecPerBlock: 26, g1Blocks: 1, g1Data: 108, g2Blocks: 0, g2Data: 0, align: [6, 30] },
  { version: 6, dataCodewords: 136, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 0, g2Data: 0, align: [6, 34] },
  { version: 7, dataCodewords: 156, ecPerBlock: 20, g1Blocks: 2, g1Data: 78, g2Blocks: 0, g2Data: 0, align: [6, 22, 38] },
  { version: 8, dataCodewords: 194, ecPerBlock: 24, g1Blocks: 2, g1Data: 97, g2Blocks: 0, g2Data: 0, align: [6, 24, 42] },
  { version: 9, dataCodewords: 232, ecPerBlock: 30, g1Blocks: 2, g1Data: 116, g2Blocks: 0, g2Data: 0, align: [6, 26, 46] },
  { version: 10, dataCodewords: 274, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69, align: [6, 28, 50] },
  { version: 11, dataCodewords: 324, ecPerBlock: 20, g1Blocks: 4, g1Data: 81, g2Blocks: 0, g2Data: 0, align: [6, 30, 54] },
  { version: 12, dataCodewords: 370, ecPerBlock: 24, g1Blocks: 2, g1Data: 92, g2Blocks: 2, g2Data: 93, align: [6, 32, 58] },
  { version: 13, dataCodewords: 428, ecPerBlock: 26, g1Blocks: 4, g1Data: 107, g2Blocks: 0, g2Data: 0, align: [6, 34, 62] },
  { version: 14, dataCodewords: 461, ecPerBlock: 30, g1Blocks: 3, g1Data: 115, g2Blocks: 1, g2Data: 116, align: [6, 26, 46, 66] },
];

const QR_GF_EXP = new Uint8Array(512);
const QR_GF_LOG = new Uint8Array(256);

(function qrInitGaloisTables(): void {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    QR_GF_EXP[i] = x;
    QR_GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    QR_GF_EXP[i] = QR_GF_EXP[i - 255];
  }
})();

function qrGfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]];
}

function qrRsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = QR_GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= qrGfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function qrRsComputeEc(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = qrRsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j += 1) {
      rem[j] = rem[j + 1] ^ qrGfMul(gen[j + 1], factor);
    }
    rem[ecCount - 1] = qrGfMul(gen[ecCount], factor);
  }
  return rem;
}

function qrEncodeCodewords(payloadBytes: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100) + character count indicator (8 bits V1-9, 16 bits V10-14)
  pushBits(0b0100, 4);
  pushBits(payloadBytes.length, spec.version <= 9 ? 8 : 16);
  for (let i = 0; i < payloadBytes.length; i += 1) {
    pushBits(payloadBytes[i], 8);
  }

  const maxDataBits = spec.dataCodewords * 8;
  const termLen = Math.min(4, maxDataBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(spec.dataCodewords);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) {
      b = (b << 1) | bits[i + j];
    }
    dataCw[byteIdx++] = b;
  }
  let padToggle = 0;
  while (byteIdx < spec.dataCodewords) {
    dataCw[byteIdx++] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }

  // Split into RS blocks and interleave data + error-correction codewords
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < spec.g1Blocks; i += 1) {
    const slice = dataCw.subarray(offset, offset + spec.g1Data);
    offset += spec.g1Data;
    dataBlocks.push(slice);
    ecBlocks.push(qrRsComputeEc(slice, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.g2Blocks; i += 1) {
    const slice = dataCw.subarray(offset, offset + spec.g2Data);
    offset += spec.g2Data;
    dataBlocks.push(slice);
    ecBlocks.push(qrRsComputeEc(slice, spec.ecPerBlock));
  }

  const maxBlockData = Math.max(spec.g1Data, spec.g2Data);
  const totalBlocks = spec.g1Blocks + spec.g2Blocks;
  const out = new Uint8Array(spec.dataCodewords + totalBlocks * spec.ecPerBlock);
  let outPos = 0;
  for (let i = 0; i < maxBlockData; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out[outPos++] = blk[i];
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      out[outPos++] = ec[i];
    }
  }
  return out;
}

function qrFormatBitsLevelL(mask: number): number {
  const data = (0b01 << 3) | (mask & 7);
  let rem = data << 10;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function qrVersionInfoBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i -= 1) {
    if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function qrMaskCondition(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function qrEvaluatePenalty(modules: Uint8Array, size: number): number {
  let penalty = 0;
  const at = (r: number, c: number) => modules[r * size + c];

  // Rule 1: adjacent modules in row/column of same color
  for (let r = 0; r < size; r += 1) {
    let runColor = at(r, 0);
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      const cur = at(r, c);
      if (cur === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = cur;
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = at(0, c);
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      const cur = at(r, c);
      if (cur === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = cur;
        runLen = 1;
      }
    }
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = at(r, c);
      if (v === at(r, c + 1) && v === at(r + 1, c) && v === at(r + 1, c + 1)) {
        penalty += 3;
      }
    }
  }

  // Rule 4: dark module balance
  let dark = 0;
  for (let i = 0; i < modules.length; i += 1) {
    if (modules[i]) dark += 1;
  }
  const k = Math.floor(Math.abs((dark * 100) / modules.length - 50) / 5);
  penalty += k * 10;
  return penalty;
}

function qrBuildMatrix(text: string): { size: number; modules: Uint8Array } | null {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_LEVEL_L_SPECS.find((s) => {
    const headerBytes = s.version <= 9 ? 2 : 3;
    return bytes.length + headerBytes <= s.dataCodewords;
  });
  if (!spec) return null;

  const size = spec.version * 4 + 17;
  const baseModules = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    baseModules[r * size + c] = dark ? 1 : 0;
    isFunc[r * size + c] = 1;
  };

  // Finder patterns + 1-module white separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || c < 0 || r >= size || c >= size) continue;
        const inBorder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inBorder &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  for (const r of spec.align) {
    for (const c of spec.align) {
      if (isFunc[r * size + c]) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(r + dr, c + dc, dark);
        }
      }
    }
  }

  // Reserve format info strips + dark module
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i += 1) {
    setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version information areas (Version >= 7)
  if (spec.version >= 7) {
    const vBits = qrVersionInfoBits(spec.version);
    for (let i = 0; i < 18; i += 1) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place interleaved codewords in zigzag right-to-left 2-column strips
  const codewords = qrEncodeCodewords(bytes, spec);
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert += 1) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        if (isFunc[r * size + c]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        baseModules[r * size + c] = dark;
      }
    }
    upward = !upward;
  }

  const writeFormat = (buf: Uint8Array, mask: number) => {
    const bits = qrFormatBitsLevelL(mask);
    const bitAt = (i: number) => ((bits >>> i) & 1) as 0 | 1;
    // Around top-left finder
    for (let i = 0; i <= 5; i += 1) buf[i * size + 8] = bitAt(i);
    buf[7 * size + 8] = bitAt(6);
    buf[8 * size + 8] = bitAt(7);
    buf[8 * size + 7] = bitAt(8);
    for (let i = 9; i < 15; i += 1) buf[8 * size + (14 - i)] = bitAt(i);
    // Split between bottom-left and top-right finders
    for (let i = 0; i < 8; i += 1) buf[8 * size + (size - 1 - i)] = bitAt(i);
    for (let i = 8; i < 15; i += 1) buf[(size - 15 + i) * size + 8] = bitAt(i);
  };

  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestModules = baseModules;
  for (let mask = 0; mask < 8; mask += 1) {
    const trial = new Uint8Array(baseModules);
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (!isFunc[r * size + c] && qrMaskCondition(mask, r, c)) {
          trial[r * size + c] ^= 1;
        }
      }
    }
    writeFormat(trial, mask);
    const pen = qrEvaluatePenalty(trial, size);
    if (pen < bestPenalty) {
      bestPenalty = pen;
      bestModules = trial;
    }
  }

  return { size, modules: bestModules };
}

export function renderQrCodeSvg(text: string): { svg: SVGSVGElement; svgMarkup: string } | null {
  const built = qrBuildMatrix(text);
  if (!built) return null;
  const quiet = 4;
  const full = built.size + quiet * 2;
  const parts: string[] = [];
  for (let r = 0; r < built.size; r += 1) {
    for (let c = 0; c < built.size; c += 1) {
      if (built.modules[r * built.size + c]) {
        parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  const pathData = parts.join("");
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${full} ${full}`);
  svg.setAttribute("width", "220");
  svg.setAttribute("height", "220");
  svg.setAttribute("class", "qr-svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "WireGuard configuration QR code");

  const bgRect = document.createElementNS(ns, "rect");
  bgRect.setAttribute("width", String(full));
  bgRect.setAttribute("height", String(full));
  bgRect.setAttribute("class", "qr-bg");
  svg.appendChild(bgRect);

  const pathEl = document.createElementNS(ns, "path");
  pathEl.setAttribute("d", pathData);
  pathEl.setAttribute("class", "qr-fg");
  svg.appendChild(pathEl);

  const svgMarkup =
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${full} ${full}" width="320" height="320" shape-rendering="crispEdges">` +
    `<rect width="${full}" height="${full}" fill="#ffffff"/>` +
    `<path d="${pathData}" fill="#0f172a"/>` +
    `</svg>\n`;

  return { svg, svgMarkup };
}
