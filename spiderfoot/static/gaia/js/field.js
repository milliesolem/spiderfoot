// The landing background: a halftone dot field that drifts like slow weather, and
// glows red under the cursor. One canvas, no assets, paused when hidden, still when
// the reader asks for reduced motion.
const canvas = document.getElementById("gaia-field");
const g = canvas?.getContext("2d", { alpha: true });
const STEP = 10;
const LEVELS = 7;
const FRAME_MS = 1000 / 30;
const RADIUS = 190;
const ACCENT = getComputedStyle(document.documentElement).getPropertyValue("--accent-rgb").trim() || "251 63 95";
const still = matchMedia("(prefers-reduced-motion: reduce)");

let width = 0, height = 0, ratio = 1, last = 0, raf = 0;
const pointer = { x: -1e4, y: -1e4, power: 0, target: 0 };

function resize() {
  ratio = Math.min(devicePixelRatio || 1, 2);
  width = innerWidth; height = innerHeight;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  g.setTransform(ratio, 0, 0, ratio, 0, 0);
  draw(performance.now());
}

// Three interfering waves, folded so that dots gather in patches and leave
// wide calm areas between them.
function weather(x, y, t) {
  const a = Math.sin(x * 0.0023 + t * 0.11 + 1.4 * Math.sin(y * 0.0019 - t * 0.07));
  const b = Math.sin(y * 0.0034 - t * 0.09 + 1.8 * Math.sin(x * 0.0014 + t * 0.05));
  const c = Math.sin((x + y) * 0.0047 + t * 0.13);
  return (a + b + 0.6 * c + 2.6) / 5.2;
}
const ramp = (lo, hi, v) => {
  const k = Math.max(0, Math.min(1, (v - lo) / (hi - lo)));
  return k * k * (3 - 2 * k);
};

function draw(now) {
  const t = still.matches ? 40 : now / 1000;
  g.clearRect(0, 0, width, height);
  pointer.power += (pointer.target - pointer.power) * 0.1;
  const pale = Array.from({ length: LEVELS }, () => []);
  const red = Array.from({ length: LEVELS }, () => []);
  const cx = width / 2, cy = height * 0.42;
  const reach = Math.max(width, height) * 0.2;
  for (let y = STEP / 2; y < height; y += STEP) {
    for (let x = STEP / 2; x < width; x += STEP) {
      // keep the search box in clear air, unless the cursor is there
      const clear = ramp(reach * 0.75, reach * 2, Math.hypot((x - cx) * 0.7, y - cy));
      const base = ramp(0.56, 0.86, weather(x, y, t)) * (0.35 + 0.65 * clear);
      const near = pointer.power * Math.max(0, 1 - Math.hypot(x - pointer.x, y - pointer.y) / RADIUS);
      const glow = near * near * (3 - 2 * near);
      const v = Math.min(1, base + glow);
      if (v < 0.04) continue;
      const warm = glow > 0.02 || weather(y * 1.3 + 900, x * 1.3, t * 0.6) > 0.72;
      (warm ? red : pale)[Math.min(LEVELS - 1, Math.floor(v * LEVELS))].push(x, y);
    }
  }
  const paint = (groups, rgb, peak) => groups.forEach((cells, level) => {
    if (!cells.length) return;
    const k = (level + 1) / LEVELS;
    const size = 1 + k * 1.1;
    g.fillStyle = `rgb(${rgb} / ${(k * peak).toFixed(3)})`;
    g.beginPath();
    for (let i = 0; i < cells.length; i += 2) g.rect(cells[i] - size / 2, cells[i + 1] - size / 2, size, size);
    g.fill();
  });
  paint(pale, "255 255 255", 0.3);
  paint(red, ACCENT, 0.95);
}

function tick(now) {
  raf = requestAnimationFrame(tick);
  if (now - last < FRAME_MS) return;
  last = now;
  draw(now);
}
function start() {
  cancelAnimationFrame(raf);
  if (!still.matches && !document.hidden) raf = requestAnimationFrame(tick);
}

if (g) {
  addEventListener("resize", resize);
  addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch") return;
    pointer.x = event.clientX; pointer.y = event.clientY; pointer.target = 1;
    if (still.matches) draw(performance.now());
  }, { passive: true });
  document.documentElement.addEventListener("pointerleave", () => { pointer.target = 0; });
  document.addEventListener("visibilitychange", start);
  still.addEventListener?.("change", () => { resize(); start(); });
  resize();
  start();
}
