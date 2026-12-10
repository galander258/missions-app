// Turns a selfie into a painted "loading-screen" style character portrait, entirely on-device.
// Pipeline: person segmentation (MediaPipe) → crop on the head → painterly Kuwahara filter →
// cel-shaded tones + colour grade → ink outlines → neon sunset backdrop with rim light.

const BASE = new URL('./vendor/mediapipe/', import.meta.url).href;
let segmenterP = null;

async function getSegmenter() {
  if (!segmenterP) segmenterP = (async () => {
    const { FilesetResolver, ImageSegmenter } = await import('./vendor/mediapipe/vision_bundle.mjs');
    const fileset = await FilesetResolver.forVisionTasks(BASE + 'wasm');
    return ImageSegmenter.createFromOptions(fileset, {
      baseOptions: { modelAssetPath: BASE + 'selfie_segmenter.tflite', delegate: 'CPU' },
      runningMode: 'IMAGE', outputConfidenceMasks: true, outputCategoryMask: false,
    });
  })().catch((e) => { segmenterP = null; throw e; });
  return segmenterP;
}

async function personMask(canvas) {
  const seg = await getSegmenter();
  let out = null;
  seg.segment(canvas, (res) => {
    const m = res.confidenceMasks[0];
    out = { data: Float32Array.from(m.getAsFloat32Array()), w: m.width, h: m.height };
  });
  return out;
}

const loadImage = (src) => new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error('Could not read that photo.')); i.src = src; });
const mkCanvas = (w, h) => { const c = document.createElement('canvas'); c.width = w; c.height = h; return c; };
const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);

/* Separable box blur on a Float32Array (single channel), repeated = ~gaussian. */
function blur(src, w, h, r, passes = 3) {
  let a = Float32Array.from(src), b = new Float32Array(src.length);
  const k = 2 * r + 1;
  for (let p = 0; p < passes; p++) {
    for (let y = 0; y < h; y++) {
      let s = 0; const row = y * w;
      for (let x = -r; x <= r; x++) s += a[row + clamp(x, 0, w - 1)];
      for (let x = 0; x < w; x++) { b[row + x] = s / k; s += a[row + clamp(x + r + 1, 0, w - 1)] - a[row + clamp(x - r, 0, w - 1)]; }
    }
    for (let x = 0; x < w; x++) {
      let s = 0;
      for (let y = -r; y <= r; y++) s += b[clamp(y, 0, h - 1) * w + x];
      for (let y = 0; y < h; y++) { a[y * w + x] = s / k; s += b[clamp(y + r + 1, 0, h - 1) * w + x] - b[clamp(y - r, 0, h - 1) * w + x]; }
    }
  }
  return a;
}

/* Kuwahara filter via summed-area tables: flattens skin & hair into painted strokes, keeps edges. */
function kuwahara(px, w, h, r) {
  const W1 = w + 1, n = W1 * (h + 1);
  const S = [new Float64Array(n), new Float64Array(n), new Float64Array(n), new Float64Array(n), new Float64Array(n)];
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const p = (y * w + x) * 4, i = (y + 1) * W1 + x + 1;
    const R = px[p], G = px[p + 1], B = px[p + 2], L = 0.299 * R + 0.587 * G + 0.114 * B;
    const v = [R, G, B, L, L * L];
    for (let c = 0; c < 5; c++) S[c][i] = v[c] + S[c][i - 1] + S[c][i - W1] - S[c][i - W1 - 1];
  }
  const sum = (T, x0, y0, x1, y1) => T[(y1 + 1) * W1 + x1 + 1] - T[y0 * W1 + x1 + 1] - T[(y1 + 1) * W1 + x0] + T[y0 * W1 + x0];
  const out = new Uint8ClampedArray(px.length);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    let best = Infinity, br = 0, bg = 0, bb = 0;
    const xs = [[Math.max(0, x - r), x], [x, Math.min(w - 1, x + r)]], ys = [[Math.max(0, y - r), y], [y, Math.min(h - 1, y + r)]];
    for (const [x0, x1] of xs) for (const [y0, y1] of ys) {
      const c = (x1 - x0 + 1) * (y1 - y0 + 1);
      const mL = sum(S[3], x0, y0, x1, y1) / c, v = sum(S[4], x0, y0, x1, y1) / c - mL * mL;
      if (v < best) { best = v; br = sum(S[0], x0, y0, x1, y1) / c; bg = sum(S[1], x0, y0, x1, y1) / c; bb = sum(S[2], x0, y0, x1, y1) / c; }
    }
    const p = (y * w + x) * 4; out[p] = br; out[p + 1] = bg; out[p + 2] = bb; out[p + 3] = 255;
  }
  return out;
}

/* Light blur of an RGBA buffer to melt the square edges the Kuwahara filter leaves behind. */
function softenRGBA(px, w, h, r) {
  const N = w * h, ch = [0, 1, 2].map((c) => { const a = new Float32Array(N); for (let i = 0; i < N; i++) a[i] = px[i * 4 + c]; return blur(a, w, h, r, 2); });
  for (let i = 0; i < N; i++) for (let c = 0; c < 3; c++) px[i * 4 + c] = px[i * 4 + c] * 0.35 + ch[c][i] * 0.65;
  return px;
}

/* Stretch the person's tones to full range and lift the shadows (selfies are usually dim). */
function autoLevels(px, mask, N) {
  const hist = new Uint32Array(256); let tot = 0;
  for (let i = 0; i < N; i++) if (mask[i] > 0.5) { const p = i * 4; hist[Math.round(0.299 * px[p] + 0.587 * px[p + 1] + 0.114 * px[p + 2])]++; tot++; }
  if (tot < 100) return;
  let lo = 0, hi = 255, acc = 0;
  for (let v = 0; v < 256; v++) { acc += hist[v]; if (acc > tot * 0.01) { lo = v; break; } }
  acc = 0; for (let v = 255; v >= 0; v--) { acc += hist[v]; if (acc > tot * 0.01) { hi = v; break; } }
  const span = Math.max(40, hi - lo);
  const lut = new Uint8ClampedArray(256);
  for (let v = 0; v < 256; v++) lut[v] = 255 * Math.pow(clamp((v - lo) / span, 0, 1), 0.95) * 0.94 + 6;
  for (let i = 0; i < N * 4; i += 4) { px[i] = lut[px[i]]; px[i + 1] = lut[px[i + 1]]; px[i + 2] = lut[px[i + 2]]; }
}

/* Neon sunset backdrop: gradient sky, striped sun, skyline, palm silhouettes. */
function drawBackdrop(ctx, w, h, sunX) {
  const g = ctx.createLinearGradient(0, 0, 0, h);
  [[0, '#1d0636'], [0.28, '#53105e'], [0.5, '#b81f68'], [0.66, '#ff4f6a'], [0.8, '#ff9a4a'], [1, '#ffd37a']].forEach(([o, c]) => g.addColorStop(o, c));
  ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
  // sun with stripes
  const R = w * 0.42, cy = h * 0.6;
  ctx.save(); ctx.beginPath(); ctx.arc(sunX, cy, R, 0, Math.PI * 2); ctx.clip();
  const sg = ctx.createLinearGradient(0, cy - R, 0, cy + R);
  sg.addColorStop(0, '#fff07a'); sg.addColorStop(0.55, '#ff9d3d'); sg.addColorStop(1, '#ff3d8b');
  ctx.fillStyle = sg; ctx.fillRect(sunX - R, cy - R, 2 * R, 2 * R);
  for (let i = 0; i < 9; i++) { const y = cy + i * i * R * 0.012 + i * R * 0.06; ctx.clearRect(sunX - R, y, 2 * R, R * (0.012 + i * 0.006)); }
  ctx.restore();
  // redraw sky through stripes
  ctx.save(); ctx.globalCompositeOperation = 'destination-over'; ctx.fillStyle = g; ctx.fillRect(0, 0, w, h); ctx.restore();
  // glow
  const gl = ctx.createRadialGradient(sunX, cy, R * 0.6, sunX, cy, R * 1.8);
  gl.addColorStop(0, 'rgba(255,150,90,.35)'); gl.addColorStop(1, 'rgba(255,60,120,0)');
  ctx.fillStyle = gl; ctx.fillRect(0, 0, w, h);
  // skyline
  ctx.fillStyle = '#2a0a3a';
  let x = 0; const base = h * 0.8;
  const rnd = mulberry(7);
  while (x < w) { const bw = w * (0.04 + rnd() * 0.07), bh = h * (0.04 + rnd() * 0.16); ctx.fillRect(x, base - bh, bw + 1, bh + 1); x += bw; }
  ctx.fillRect(0, base, w, h - base);
  // palms
  palm(ctx, w * 0.08, h, h * 0.62, -0.15, w);
  palm(ctx, w * 0.95, h, h * 0.55, 0.12, w);
  palm(ctx, w * 0.82, h, h * 0.38, -0.05, w);
}
function mulberry(a) { return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
function palm(ctx, x, y, height, lean, w) {
  ctx.save(); ctx.fillStyle = '#16041f'; ctx.strokeStyle = '#16041f';
  const tx = x + lean * height, ty = y - height;
  ctx.lineWidth = w * 0.018; ctx.lineCap = 'round';
  ctx.beginPath(); ctx.moveTo(x, y); ctx.quadraticCurveTo(x + lean * height * 0.2, y - height * 0.6, tx, ty); ctx.stroke();
  const L = w * 0.17;
  for (let i = 0; i < 7; i++) {
    const a = -Math.PI / 2 + (i - 3) * 0.55 + (i % 2) * 0.1;
    const ex = tx + Math.cos(a) * L * 1.1, ey = ty + Math.sin(a) * L * 0.55 + L * 0.35;
    ctx.beginPath(); ctx.moveTo(tx, ty);
    ctx.quadraticCurveTo(tx + Math.cos(a) * L * 0.6, ty + Math.sin(a) * L * 0.9 - L * 0.1, ex, ey);
    ctx.quadraticCurveTo(tx + Math.cos(a) * L * 0.5, ty + Math.sin(a) * L * 0.5, tx, ty);
    ctx.fill();
  }
  ctx.restore();
}

/**
 * Make a character portrait from an image file / blob / URL.
 * @returns {Promise<{dataUrl:string, canvas:HTMLCanvasElement, segmented:boolean}>}
 */
export async function makeCharacter(input, { width = 480, height = 600, quality = 0.85 } = {}) {
  const url = typeof input === 'string' ? input : URL.createObjectURL(input);
  const img = await loadImage(url);
  if (typeof input !== 'string') URL.revokeObjectURL(url);

  // 1) find the person + head on a small copy
  const s = Math.min(1, 512 / Math.max(img.width, img.height));
  const small = mkCanvas(Math.round(img.width * s), Math.round(img.height * s));
  small.getContext('2d').drawImage(img, 0, 0, small.width, small.height);
  let segmented = true, m0 = null;
  try { m0 = await personMask(small); } catch (e) { console.warn('segmentation unavailable', e); segmented = false; }

  let headTop = 0, headCx = img.width / 2;
  if (m0) {
    let top = -1, sx = 0, cnt = 0;
    for (let y = 0; y < m0.h && top < 0; y++) for (let x = 0; x < m0.w; x++) if (m0.data[y * m0.w + x] > 0.6) { top = y; break; }
    if (top < 0) segmented = false;
    else {
      const band = Math.round(m0.h * 0.25);
      for (let y = top; y < Math.min(m0.h, top + band); y++) for (let x = 0; x < m0.w; x++) if (m0.data[y * m0.w + x] > 0.6) { sx += x; cnt++; }
      headTop = (top / m0.h) * img.height; headCx = (cnt ? sx / cnt / m0.w : 0.5) * img.width;
    }
  }

  // 2) crop 4:5 around the head
  const ar = width / height;
  let cw = Math.min(img.width, img.height * ar), ch = cw / ar;
  if (ch > img.height) { ch = img.height; cw = ch * ar; }
  const cx = clamp(headCx - cw / 2, 0, img.width - cw);
  const cy = clamp(headTop - ch * 0.07, 0, img.height - ch);
  const crop = mkCanvas(width, height); const cctx = crop.getContext('2d', { willReadFrequently: true });
  cctx.drawImage(img, cx, cy, cw, ch, 0, 0, width, height);
  const N = width * height;

  // 3) crisp mask on the crop
  let mask = new Float32Array(N).fill(1);
  if (segmented) {
    try {
      const m = await personMask(crop);
      for (let i = 0; i < N; i++) mask[i] = clamp((m.data[i] - 0.35) / 0.4, 0, 1);
      mask = blur(mask, width, height, 1, 2);
    } catch { segmented = false; }
  }

  // 4) paint the person
  const src = cctx.getImageData(0, 0, width, height).data;
  autoLevels(src, mask, N);
  const r = Math.max(2, Math.round(width / 150));
  const painted = softenRGBA(kuwahara(kuwahara(src, width, height, r), width, height, Math.max(2, r - 1)), width, height, Math.max(1, Math.round(width / 400)));

  // ink lines: difference of gaussians on a smoothed luminance, so only strong contours get inked
  const lum = new Float32Array(N);
  for (let i = 0; i < N; i++) lum[i] = 0.299 * painted[i * 4] + 0.587 * painted[i * 4 + 1] + 0.114 * painted[i * 4 + 2];
  const sc = width / 800;
  const g1 = blur(lum, width, height, Math.max(1, Math.round(1.5 * sc)), 2), g2 = blur(lum, width, height, Math.max(2, Math.round(3.5 * sc)), 3);
  const thr = 4.5;

  // 5) backdrop + rim light
  const out = mkCanvas(width, height); const octx = out.getContext('2d', { willReadFrequently: true });
  if (segmented) drawBackdrop(octx, width, height, width * 0.5);
  const bg = octx.getImageData(0, 0, width, height); const B = bg.data;
  const outerGlow = segmented ? blur(mask, width, height, Math.round(width / 40), 3) : null;
  const inner = segmented ? blur(mask, width, height, Math.round(width / 100), 2) : null;

  for (let i = 0; i < N; i++) {
    const p = i * 4;
    let R = painted[p], G = painted[p + 1], Bl = painted[p + 2];
    let L = 0.299 * R + 0.587 * G + 0.114 * Bl;
    // cel shading: pull luminance toward 6 bands
    const Lq = (Math.round((L / 255) * 5) / 5) * 255;
    const Ln = clamp(L * 0.68 + Lq * 0.32, 0, 255);
    const k = L > 1 ? Ln / L : 1; R *= k; G *= k; Bl *= k; L = Ln;
    // contrast + saturation
    const t = L / 255, c = t * t * (3 - 2 * t); const L2 = (t * 0.4 + c * 0.6) * 255; const k2 = L > 1 ? L2 / L : 1;
    R *= k2; G *= k2; Bl *= k2; L = L2;
    const sat = 1.3; R = L + (R - L) * sat; G = L + (G - L) * sat; Bl = L + (Bl - L) * sat;
    // colour grade: purple shadows, warm sunset highlights
    const tt = L / 255;
    R += (1 - tt) * -6 + tt * 18; G += (1 - tt) * -14 + tt * 4; Bl += (1 - tt) * 26 + tt * -14;
    // ink
    const d = g1[i] - g2[i];
    const ink = d < -thr ? clamp(1 - (-d - thr) * 0.09, 0.12, 1) : 1;
    R *= ink; G *= ink; Bl *= ink;
    if (segmented) {
      // warm rim light along the silhouette edge
      const rim = clamp((mask[i] - inner[i]) * 3.2, 0, 1) * 0.85;
      R += rim * 255 * 0.9; G += rim * 140 * 0.9; Bl += rim * 90 * 0.9;
      const a = mask[i];
      const glow = clamp(outerGlow[i] * (1 - a) * 1.4, 0, 1) * 0.55;
      const bR = B[p] + glow * (255 - B[p]), bG = B[p + 1] + glow * (120 - B[p + 1]) * 0.6, bB = B[p + 2] + glow * (170 - B[p + 2]) * 0.6;
      R = R * a + bR * (1 - a); G = G * a + bG * (1 - a); Bl = Bl * a + bB * (1 - a);
    }
    B[p] = clamp(R, 0, 255); B[p + 1] = clamp(G, 0, 255); B[p + 2] = clamp(Bl, 0, 255); B[p + 3] = 255;
  }
  octx.putImageData(bg, 0, 0);

  // vignette + film grain-ish scanlines
  const v = octx.createRadialGradient(width / 2, height * 0.45, height * 0.35, width / 2, height * 0.45, height * 0.85);
  v.addColorStop(0, 'rgba(0,0,0,0)'); v.addColorStop(1, 'rgba(20,0,30,.45)');
  octx.fillStyle = v; octx.fillRect(0, 0, width, height);
  octx.lineWidth = Math.max(4, width / 60); octx.strokeStyle = '#000'; octx.strokeRect(0, 0, width, height);
  return { dataUrl: out.toDataURL('image/jpeg', quality), canvas: out, segmented };
}

/* Poster-style "character card" with name banner — for sharing / the passed screen. */
export function characterCard(portraitCanvas, name, tagline = 'will appreciate this.') {
  const w = portraitCanvas.width, h = portraitCanvas.height;
  const c = mkCanvas(w, h); const x = c.getContext('2d');
  x.drawImage(portraitCanvas, 0, 0);
  const g = x.createLinearGradient(0, h * 0.62, 0, h); g.addColorStop(0, 'rgba(10,0,20,0)'); g.addColorStop(1, 'rgba(10,0,20,.85)');
  x.fillStyle = g; x.fillRect(0, h * 0.6, w, h * 0.4);
  x.save(); x.translate(w * 0.06, h * 0.9); x.rotate(-0.06);
  x.font = `${Math.round(w * 0.2)}px Anton, Impact, sans-serif`; x.textBaseline = 'alphabetic';
  x.lineJoin = 'round'; x.lineWidth = w * 0.022; x.strokeStyle = '#000'; x.strokeText(name.toUpperCase(), 0, 0);
  const tg = x.createLinearGradient(0, -w * 0.2, 0, 0); tg.addColorStop(0, '#fff3a0'); tg.addColorStop(1, '#ffb03d');
  x.fillStyle = tg; x.fillText(name.toUpperCase(), 0, 0);
  x.font = `${Math.round(w * 0.055)}px Anton, Impact, sans-serif`;
  x.lineWidth = w * 0.012; x.strokeText(tagline.toUpperCase(), w * 0.01, w * 0.075);
  x.fillStyle = '#ff5b9a'; x.fillText(tagline.toUpperCase(), w * 0.01, w * 0.075);
  x.restore();
  x.lineWidth = Math.max(4, w / 60); x.strokeStyle = '#000'; x.strokeRect(0, 0, w, h);
  return c;
}
