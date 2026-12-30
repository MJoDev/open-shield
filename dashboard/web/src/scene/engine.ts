import type { Verdict } from "../types";
import { FRAGMENT, MAX_HITS, VERTEX } from "./shader";

export interface Dome {
  x: number;
  y: number;
  r: number;
  /** The way requests travel: across on wide layouts, down on narrow ones. */
  down: boolean;
}

export interface SceneOptions {
  /** Where the membrane sits for a given canvas size. */
  layout: (width: number, height: number) => Dome;
  /** Invented requests per second. Zero where every particle must be real. */
  ambient: number;
}

interface Particle {
  x: number;
  y: number;
  speed: number;
  hostile: boolean;
  inside: boolean;
  /** Pixels travelled since crossing. */
  travelled: number;
  label: string;
}
interface Shard {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  size: number;
}
interface Label {
  x: number;
  y: number;
  text: string;
  life: number;
}

const INK = "#10262b";
const PEARL = "#f7f1e8";
const CLAY = "#a8401f";
const MAX_PARTICLES = 90;
const OPENING_S = 0.85;
// Requests dissolve this far past the membrane, before they reach the text.
const REACH = { across: 210, down: 64 };

/**
 * Draws the membrane (WebGL) and the requests crossing it (2D, on top).
 *
 * It owns no clock while stopped: with motion off it paints one still frame
 * per resize, and a canvas that is hidden or off screen costs nothing.
 */
export class Scene {
  private gl: WebGLRenderingContext | null;
  private ctx: CanvasRenderingContext2D | null;
  private uniforms: Record<string, WebGLUniformLocation | null> = {};
  private width = 0;
  private height = 0;
  private ratio = 1;
  private quality = 1;
  private slowFrames = 0;
  private frame = 0;
  private last = 0;
  private time = 20;
  private due = 0;
  private alarm = 0;
  private opening = -1;
  private playing = false;
  private onScreen = true;
  private pointer = { x: -9999, y: -9999 };
  private particles: Particle[] = [];
  private shards: Shard[] = [];
  private labels: Label[] = [];
  private hits: { x: number; y: number; age: number; force: number }[] = [];

  constructor(
    private back: HTMLCanvasElement,
    private front: HTMLCanvasElement,
    private options: SceneOptions,
  ) {
    this.gl = back.getContext("webgl", { antialias: false, alpha: true });
    this.ctx = front.getContext("2d");
    if (this.gl && !this.compile(this.gl)) this.gl = null;
    back.addEventListener("webglcontextlost", this.onLost);
  }

  private onLost = (event: Event) => {
    // The stylesheet paints a still version of the scene behind the canvas.
    event.preventDefault();
    this.gl = null;
    this.back.style.visibility = "hidden";
  };

  private compile(gl: WebGLRenderingContext): boolean {
    const program = gl.createProgram();
    if (!program) return false;
    for (const [type, source] of [
      [gl.VERTEX_SHADER, VERTEX],
      [gl.FRAGMENT_SHADER, FRAGMENT],
    ] as const) {
      const shader = gl.createShader(type);
      if (!shader) return false;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(program, shader);
    }
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return false;
    gl.useProgram(program);

    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 3, -1, -1, 3]),
      gl.STATIC_DRAW,
    );
    const slot = gl.getAttribLocation(program, "a");
    gl.enableVertexAttribArray(slot);
    gl.vertexAttribPointer(slot, 2, gl.FLOAT, false, 0, 0);
    for (const name of ["ratio", "height", "t", "dome", "alarm", "calm", "pointer", "hits"]) {
      this.uniforms[name] = gl.getUniformLocation(program, name);
    }
    return true;
  }

  resize(width: number, height: number) {
    this.width = width;
    this.height = height;
    if (width === 0 || height === 0) {
      this.sync();
      return;
    }
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.front.width = Math.round(width * dpr);
    this.front.height = Math.round(height * dpr);
    this.ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
    // The field is soft, so the expensive half is drawn below device
    // resolution; nobody can see the difference and laptops can hear it.
    this.ratio = Math.min(dpr, 1.25) * this.quality;
    this.back.width = Math.max(1, Math.round(width * this.ratio));
    this.back.height = Math.max(1, Math.round(height * this.ratio));
    this.draw();
    this.sync();
  }

  setPlaying(playing: boolean) {
    this.playing = playing;
    if (!playing) {
      this.particles = [];
      this.shards = [];
      this.labels = [];
      this.hits = [];
    }
    if (this.width > 0) this.draw();
    this.sync();
  }

  setOnScreen(onScreen: boolean) {
    this.onScreen = onScreen;
    this.sync();
  }

  pointAt(x: number, y: number) {
    this.pointer = { x, y };
  }

  /** Sends one request at the membrane. */
  fire(verdict: Verdict, label = "", lane?: number) {
    if (!this.running() || this.particles.length >= MAX_PARTICLES) return;
    const dome = this.options.layout(this.width, this.height);
    const across = dome.down ? this.width : this.height;
    const centre = dome.down ? dome.x : dome.y;
    const reach = dome.r * 0.8;
    const low = Math.max(12, centre - reach);
    const high = Math.min(across - 12, centre + reach);
    const at = lane ?? low + Math.random() * (high - low);
    this.particles.push({
      x: dome.down ? at : -20,
      y: dome.down ? -20 : at,
      speed: 260 + Math.random() * 240,
      hostile: verdict === "block",
      inside: false,
      travelled: 0,
      label,
    });
  }

  /** A refused sign-in: the whole membrane takes the blow. */
  deny() {
    if (!this.running()) return;
    this.alarm = 1;
    const dome = this.options.layout(this.width, this.height);
    for (const turn of [-0.35, 0, 0.35]) {
      const angle = (dome.down ? -Math.PI / 2 : Math.PI) + turn;
      this.hit(
        dome.x + Math.cos(angle) * dome.r,
        dome.y + Math.sin(angle) * dome.r,
        1.6,
      );
    }
  }

  /** The shield opens to let someone in; resolves once it fills the screen. */
  open(): Promise<void> {
    if (!this.running()) return Promise.resolve();
    this.opening = 0;
    // A timer rather than the last frame: signing in must not depend on a
    // tab staying in the foreground.
    return new Promise((resolve) => setTimeout(resolve, OPENING_S * 1000));
  }

  destroy() {
    cancelAnimationFrame(this.frame);
    this.frame = 0;
    this.playing = false;
    this.back.removeEventListener("webglcontextlost", this.onLost);
  }

  private running() {
    return this.playing && this.onScreen && this.width > 0;
  }

  private sync() {
    if (this.running()) {
      if (!this.frame) {
        this.last = performance.now();
        this.frame = requestAnimationFrame(this.tick);
      }
    } else {
      cancelAnimationFrame(this.frame);
      this.frame = 0;
    }
  }

  private tick = (now: number) => {
    const elapsed = now - this.last;
    const dt = Math.min(elapsed / 1000, 0.05);
    this.last = now;

    // A machine that cannot keep up gets a softer field, not a slower one.
    // Browsers cap pages at 30 fps to save power, and that is not slowness.
    if (elapsed > 42 && elapsed < 250) this.slowFrames += 1;
    else this.slowFrames = Math.max(0, this.slowFrames - 1);
    if (this.slowFrames > 30 && this.quality > 0.5) {
      this.quality *= 0.7;
      this.slowFrames = 0;
      this.resize(this.width, this.height);
    }

    this.step(dt);
    this.draw();
    this.frame = requestAnimationFrame(this.tick);
  };

  private hit(x: number, y: number, force: number) {
    this.hits.unshift({ x, y, age: 0, force });
    this.hits.length = Math.min(this.hits.length, MAX_HITS);
  }

  private step(dt: number) {
    this.time += dt;
    this.alarm = Math.max(0, this.alarm - dt * 1.3);
    if (this.opening >= 0) this.opening += dt;

    this.due += dt * this.options.ambient;
    while (this.due >= 1) {
      this.due -= 1;
      this.fire(Math.random() < 0.26 ? "block" : "allow");
    }

    const dome = this.options.layout(this.width, this.height);
    for (const p of this.particles) {
      const speed = p.inside ? 95 : p.speed;
      if (p.inside) p.travelled += speed * dt;
      if (dome.down) p.y += speed * dt;
      else p.x += speed * dt;

      if (!p.inside && Math.hypot(p.x - dome.x, p.y - dome.y) <= dome.r) {
        p.inside = true;
        this.hit(p.x, p.y, p.hostile ? 1 : 0.22);
        if (p.hostile) this.shatter(p, dome);
      }
    }
    this.particles = this.particles.filter(
      (p) =>
        !(p.hostile && p.inside) &&
        p.travelled < (dome.down ? REACH.down : REACH.across),
    );

    for (const s of this.shards) {
      s.x += s.vx * dt;
      s.y += s.vy * dt;
      s.vx *= 1 - 2.2 * dt;
      s.vy *= 1 - 2.2 * dt;
      s.life -= dt * 1.5;
    }
    this.shards = this.shards.filter((s) => s.life > 0);
    for (const l of this.labels) l.life -= dt * 0.6;
    this.labels = this.labels.filter((l) => l.life > 0);
    for (const h of this.hits) h.age += dt;
    this.hits = this.hits.filter((h) => h.age < 2.4);
  }

  private shatter(p: Particle, dome: Dome) {
    const out = Math.atan2(p.y - dome.y, p.x - dome.x);
    for (let i = 0; i < 11; i++) {
      const angle = out + (Math.random() - 0.5) * 2.4;
      const speed = 70 + Math.random() * 260;
      this.shards.push({
        x: p.x,
        y: p.y,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        life: 0.6 + Math.random() * 0.4,
        size: 1.5 + Math.random() * 3.5,
      });
    }
    if (p.label) this.labels.push({ x: p.x, y: p.y, text: p.label, life: 1 });
  }

  private draw() {
    const { gl, ctx, uniforms } = this;
    const dome = this.options.layout(this.width, this.height);
    let radius = dome.r;
    let calm = 0;
    if (this.opening >= 0) {
      const k = Math.min(1, this.opening / OPENING_S);
      const eased = k < 0.5 ? 8 * k ** 4 : 1 - (-2 * k + 2) ** 4 / 2;
      calm = eased;
      radius += eased * Math.hypot(this.width, this.height) * 1.2;
    }

    if (gl) {
      gl.viewport(0, 0, this.back.width, this.back.height);
      gl.uniform1f(uniforms.ratio!, this.ratio);
      gl.uniform1f(uniforms.height!, this.height);
      gl.uniform1f(uniforms.t!, this.time);
      gl.uniform3f(uniforms.dome!, dome.x, dome.y, radius);
      gl.uniform1f(uniforms.alarm!, this.alarm);
      gl.uniform1f(uniforms.calm!, calm);
      gl.uniform2f(uniforms.pointer!, this.pointer.x, this.pointer.y);
      const packed = new Float32Array(MAX_HITS * 4).fill(-1);
      this.hits.forEach((h, i) =>
        packed.set([h.x, h.y, h.age, h.force], i * 4),
      );
      gl.uniform4fv(uniforms.hits!, packed);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }

    if (!ctx) return;
    ctx.clearRect(0, 0, this.width, this.height);
    if (this.opening >= 0) return;

    ctx.lineCap = "round";
    const reach = dome.down ? REACH.down : REACH.across;
    for (const p of this.particles) {
      const fade = 1 - p.travelled / reach;
      const tail = p.inside ? 16 : p.speed * 0.13;
      const tx = dome.down ? 0 : tail;
      const ty = dome.down ? tail : 0;
      ctx.strokeStyle = p.hostile ? CLAY : p.inside ? PEARL : INK;
      ctx.globalAlpha = (p.inside ? 0.3 : 0.38) * fade;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(p.x - tx, p.y - ty);
      ctx.lineTo(p.x, p.y);
      ctx.stroke();
      ctx.globalAlpha = fade;
      ctx.fillStyle = ctx.strokeStyle;
      // Shape carries the verdict too: diamonds break, dots get through.
      ctx.beginPath();
      if (p.hostile) {
        ctx.moveTo(p.x + 7, p.y);
        ctx.lineTo(p.x, p.y + 5);
        ctx.lineTo(p.x - 7, p.y);
        ctx.lineTo(p.x, p.y - 5);
      } else {
        ctx.arc(p.x, p.y, 3.8, 0, Math.PI * 2);
      }
      ctx.fill();
    }
    ctx.fillStyle = CLAY;
    for (const s of this.shards) {
      ctx.globalAlpha = Math.min(1, s.life * 1.6);
      ctx.save();
      ctx.translate(s.x, s.y);
      ctx.rotate(s.life * 7 + s.size);
      ctx.fillRect(-s.size, -s.size / 2, s.size * 2, s.size);
      ctx.restore();
    }
    ctx.font = '700 13px "Onest Variable", system-ui, sans-serif';
    ctx.textBaseline = "middle";
    for (const l of this.labels) {
      const lift = (1 - l.life) * 26;
      const w = ctx.measureText(l.text).width + 18;
      const x = Math.max(6, l.x - w - 14);
      const y = Math.max(16, l.y - lift);
      ctx.globalAlpha = Math.min(1, l.life * 2.5);
      ctx.fillStyle = INK;
      ctx.beginPath();
      ctx.rect(x, y - 12, w, 24);
      ctx.fill();
      ctx.fillStyle = PEARL;
      ctx.fillText(l.text, x + 9, y + 1);
    }
    ctx.globalAlpha = 1;
  }
}
