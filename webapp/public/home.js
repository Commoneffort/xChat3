// Kryptark landing page — scroll-driven gateway dive + reveal-on-scroll.
// No dependencies, no build step — matches the rest of the site.

const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ---------- Nav solidify on scroll ---------- */
const nav = document.getElementById('siteNav');
function updateNav() {
  nav.classList.toggle('scrolled', window.scrollY > 40);
}
document.addEventListener('scroll', updateNav, { passive: true });
updateNav();

/* ---------- Reveal-on-scroll ---------- */
const revealTargets = document.querySelectorAll('.reveal, .proof-rule');
const io = new IntersectionObserver((entries) => {
  for (const entry of entries) {
    if (entry.isIntersecting) {
      entry.target.classList.add('is-visible', 'in-view');
      io.unobserve(entry.target);
    }
  }
}, { threshold: 0.15 });
revealTargets.forEach((el) => io.observe(el));

/* ---------- Protocol timeline: line draws + dots light up as you scroll through it ---------- */
const protocolPath = document.querySelector('.protocol-path');
const pathDraw = document.querySelector('.path-draw');
const protocolNodes = document.querySelectorAll('.protocol-node');
let pathLength = 1000;
if (pathDraw && pathDraw.getTotalLength) {
  try { pathLength = pathDraw.getTotalLength(); } catch (e) { /* keep fallback */ }
}

function updateProtocolTimeline() {
  if (!protocolPath) return;
  const rect = protocolPath.getBoundingClientRect();
  const vh = window.innerHeight;
  const total = rect.height + vh * 0.6;
  const raw = clamp01((vh * 0.85 - rect.top) / total);
  if (pathDraw) pathDraw.style.strokeDashoffset = (pathLength * (1 - raw)).toFixed(1);
  protocolNodes.forEach((node, i) => {
    const threshold = i / Math.max(1, protocolNodes.length - 1);
    node.classList.toggle('node-lit', raw >= threshold - 0.03);
  });
}

if (reduceMotion) {
  if (pathDraw) pathDraw.style.strokeDashoffset = '0';
  protocolNodes.forEach((node) => node.classList.add('node-lit'));
} else {
  document.addEventListener('scroll', updateProtocolTimeline, { passive: true });
  updateProtocolTimeline();
}

/* ---------- Hero gateway refs ---------- */
const heroTrack = document.getElementById('heroTrack');
const gatewayWrap = document.getElementById('gatewayWrap');
const gatewayTilt = document.getElementById('gatewayTilt');
const gatewayScale = document.getElementById('gatewayScale');
const heroCopy = document.getElementById('heroCopy');
const scrollCue = document.getElementById('scrollCue');
const coreDot = document.getElementById('coreDot');
const ringOuter = document.querySelector('.ring-outer');
const ringInner = document.querySelector('.ring-inner');
const sqA = document.querySelector('.sq-a');
const sqB = document.querySelector('.sq-b');

function clamp01(v) { return Math.max(0, Math.min(1, v)); }
function smoothstep(edge0, edge1, x) {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

// Exact scale progression requested: 1 → 1.15 → 1.35 → 1.7 → 2.4 → 3.5 → 6 → 10 → 20
const SCALE_STOPS = [1, 1.15, 1.35, 1.7, 2.4, 3.5, 6, 10, 20];
function scaleForProgress(p) {
  const n = SCALE_STOPS.length - 1;
  const scaled = clamp01(p) * n;
  const i = Math.min(n - 1, Math.floor(scaled));
  const t = scaled - i;
  return SCALE_STOPS[i] + (SCALE_STOPS[i + 1] - SCALE_STOPS[i]) * t;
}

/* ---------- Scroll progress (raw target, smoothed below) ---------- */
let targetProgress = 0;
let curProgress = 0;

function updateTargetProgress() {
  if (!heroTrack) return;
  const rect = heroTrack.getBoundingClientRect();
  const vh = window.innerHeight;
  const scrollable = rect.height - vh;
  targetProgress = scrollable > 0 ? clamp01(-rect.top / scrollable) : 0;
}
document.addEventListener('scroll', updateTargetProgress, { passive: true });
updateTargetProgress();

/* ---------- Mouse tilt (inertial, max 6deg) ---------- */
let targetTiltX = 0, targetTiltY = 0; // -1..1
let curTiltX = 0, curTiltY = 0;

if (!reduceMotion && gatewayWrap) {
  window.addEventListener('pointermove', (e) => {
    const rect = gatewayWrap.getBoundingClientRect();
    if (e.clientY < rect.top || e.clientY > rect.bottom) {
      targetTiltX = 0; targetTiltY = 0;
      return;
    }
    targetTiltX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    targetTiltY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
  });
}

/* ---------- Particle field ("encrypted fragments") ---------- */
const canvas = document.getElementById('particles');
const ctx = canvas ? canvas.getContext('2d') : null;
let particles = [];
const PARTICLE_COUNT = 140;

function resizeCanvas() {
  if (!canvas) return;
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
}
function initParticles() {
  particles = Array.from({ length: PARTICLE_COUNT }, () => ({
    x: Math.random() * canvas.width,
    y: Math.random() * canvas.height,
    vx: (Math.random() - 0.5) * 0.1,
    vy: (Math.random() - 0.5) * 0.1,
    size: Math.random() * 1.6 + 0.5,
    baseAlpha: Math.random() * 0.05 + 0.02,
  }));
}
function drawParticles(burst) {
  if (!ctx) return;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  const cx = canvas.width / 2, cy = canvas.height / 2;
  for (const p of particles) {
    p.x += p.vx + (burst > 0 ? (p.x - cx) * 0.0009 * burst : 0);
    p.y += p.vy + (burst > 0 ? (p.y - cy) * 0.0009 * burst : 0);
    if (p.x < 0) p.x = canvas.width;
    if (p.x > canvas.width) p.x = 0;
    if (p.y < 0) p.y = canvas.height;
    if (p.y > canvas.height) p.y = 0;
    const alpha = Math.min(0.5, p.baseAlpha + burst * 0.05);
    ctx.fillStyle = `rgba(255,255,255,${alpha})`;
    ctx.fillRect(p.x, p.y, p.size, p.size);
  }
}

if (canvas && !reduceMotion) {
  resizeCanvas();
  initParticles();
  window.addEventListener('resize', () => { resizeCanvas(); initParticles(); });
}

/* ---------- Main loop — transform/opacity only, GPU-friendly ---------- */
// Phones: follow the finger much more closely. 0.07 felt right with a mouse wheel but lagged
// visibly behind touch scrolling, so the zoom kept going after the page had stopped.
const SMOOTHING = window.matchMedia('(max-width: 720px), (pointer: coarse)').matches ? 0.22 : 0.07;
let rafId = null;
function tick() {
  updateTargetProgress();
  curProgress += (targetProgress - curProgress) * SMOOTHING;

  curTiltX += (targetTiltX - curTiltX) * 0.05;
  curTiltY += (targetTiltY - curTiltY) * 0.05;

  // Tilt fades out fast once the dive begins — the camera takes over from "looking around".
  const tiltFade = 1 - smoothstep(0, 0.25, curProgress);
  const rx = -curTiltY * 6 * tiltFade;
  const ry = curTiltX * 6 * tiltFade;
  if (gatewayTilt) gatewayTilt.style.transform = `rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`;

  const scale = scaleForProgress(curProgress);
  const dissolve = smoothstep(0.82, 1, curProgress);
  const blur = dissolve * 10;
  if (gatewayScale) {
    gatewayScale.style.transform = `scale(${scale.toFixed(3)})`;
    gatewayScale.style.opacity = (1 - dissolve).toFixed(3);
    gatewayScale.style.filter = blur > 0.05 ? `blur(${blur.toFixed(2)}px)` : 'none';
  }

  const outerFade = 1 - smoothstep(0, 0.55, curProgress);
  const innerFade = 1 - smoothstep(0.55, 0.92, curProgress);
  if (ringOuter) ringOuter.style.opacity = outerFade.toFixed(3);
  if (sqA) sqA.style.opacity = outerFade.toFixed(3);
  if (ringInner) ringInner.style.opacity = innerFade.toFixed(3);
  if (sqB) sqB.style.opacity = innerFade.toFixed(3);

  const coreIntensity = 1 + smoothstep(0, 0.9, curProgress) * 1.6;
  if (coreDot) coreDot.style.transform = `scale(${coreIntensity.toFixed(3)})`;

  const copyFade = 1 - smoothstep(0, 0.16, curProgress);
  if (heroCopy) {
    heroCopy.style.opacity = copyFade.toFixed(3);
    heroCopy.style.transform = `translateY(${(-24 * (1 - copyFade)).toFixed(1)}px)`;
  }
  if (scrollCue) scrollCue.style.opacity = (1 - smoothstep(0, 0.04, curProgress)).toFixed(3);

  const burst = smoothstep(0.78, 1, curProgress) * 3;
  drawParticles(burst);

  rafId = requestAnimationFrame(tick);
}

function start() { if (rafId === null) rafId = requestAnimationFrame(tick); }
function stop() { if (rafId !== null) { cancelAnimationFrame(rafId); rafId = null; } }

document.addEventListener('visibilitychange', () => {
  if (document.hidden) stop(); else start();
});

if (!reduceMotion) start();
