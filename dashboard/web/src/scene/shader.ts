/** How many simultaneous impacts the membrane can ripple from. */
export const MAX_HITS = 8;

export const VERTEX = `
attribute vec2 a;
void main() { gl_Position = vec4(a, 0.0, 1.0); }
`;

/**
 * Two climates and the membrane between them. Outside the dome, a warm field
 * drifts towards it and is deflected; inside, the same light is still. Every
 * length is in CSS pixels so the picture keeps its scale on any screen.
 */
export const FRAGMENT = `
precision highp float;
uniform float ratio;
uniform float height;
uniform float t;
uniform vec3 dome;
uniform float alarm;
uniform float calm;
uniform vec2 pointer;
uniform vec4 hits[${MAX_HITS}];

float hash(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}
float noise(vec2 p) {
  vec2 i = floor(p), f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash(i), hash(i + vec2(1, 0)), f.x),
             mix(hash(i + vec2(0, 1)), hash(i + vec2(1, 1)), f.x), f.y);
}
float fbm(vec2 p) {
  float v = 0.0, a = 0.5;
  for (int i = 0; i < 4; i++) {
    v += a * noise(p);
    p = mat2(1.6, 1.2, -1.2, 1.6) * p + 7.3;
    a *= 0.5;
  }
  return v;
}

void main() {
  vec2 px = gl_FragCoord.xy / ratio;
  px.y = height - px.y;

  vec2 d = px - dome.xy;
  float dist = max(length(d), 0.001);
  vec2 n = d / dist;

  float push = (noise(n * 2.4 + t * 0.22) - 0.5) * 16.0;
  float glow = 0.0;
  for (int i = 0; i < ${MAX_HITS}; i++) {
    float age = hits[i].z;
    if (age < 0.0) continue;
    float q = distance(px, hits[i].xy);
    push += sin(q * 0.055 - age * 10.0) * exp(-q * 0.011 - age * 2.2) * 15.0 * hits[i].w;
    glow += exp(-abs(q - age * 280.0) * 0.045 - age * 2.4) * hits[i].w;
  }
  float sd = dist - dome.z + push;

  vec2 q = px / 560.0;
  q.x -= t * 0.045;
  q += n * exp(-max(sd, 0.0) / 150.0) * 0.45;
  q += (px - pointer) / 560.0 * exp(-distance(px, pointer) / 170.0) * 0.5;
  vec2 w = vec2(fbm(q + t * 0.05), fbm(q + vec2(5.2, 1.3) - t * 0.04));
  float f = fbm(q * 1.15 + w * 2.1);
  vec3 hot = mix(vec3(0.74, 0.665, 0.60), vec3(0.82, 0.77, 0.71), smoothstep(0.28, 0.48, f));
  hot = mix(hot, vec3(0.885, 0.85, 0.80), smoothstep(0.46, 0.64, f));
  hot = mix(hot, vec3(0.955, 0.94, 0.91), smoothstep(0.62, 0.80, f + w.x * 0.12));

  float depth = clamp(-sd / dome.z, 0.0, 1.0);
  vec3 cool = mix(vec3(0.15, 0.38, 0.42), vec3(0.09, 0.26, 0.295), smoothstep(0.0, 0.22, depth));
  cool = mix(cool, vec3(0.055, 0.17, 0.20), smoothstep(0.25, 1.0, depth));
  float ring = abs(fract(-sd / 58.0 - t * 0.06) - 0.5);
  cool += smoothstep(0.03, 0.0, ring) * 0.045 * (1.0 - depth);
  cool = mix(cool, vec3(0.76, 0.31, 0.18), alarm * 0.55 * exp(-depth * 6.0));

  // Ends on the exact flat petrol the shell starts from.
  cool = mix(cool, vec3(0.090, 0.259, 0.294), calm);

  vec3 col = mix(cool, hot, smoothstep(-0.8, 0.8, sd));
  vec3 rim = vec3(1.0, 0.975, 0.94);
  col = mix(col, rim, exp(-abs(sd) / 2.2) * 0.95);
  col += rim * exp(-max(sd, 0.0) / 34.0) * 0.10 * step(0.0, sd);
  col += vec3(0.35, 0.6, 0.62) * exp(min(sd, 0.0) / 26.0) * 0.13 * step(sd, 0.0);
  col += rim * min(glow, 1.0) * 0.22 * exp(-abs(sd) / 90.0);
  col += (hash(px + fract(t)) - 0.5) * 0.022;
  gl_FragColor = vec4(col, 1.0);
}
`;
