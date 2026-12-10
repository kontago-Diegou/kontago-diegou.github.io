"use strict";
// Firma Ed25519 (RFC 8032) para las claves de KontaGo. Solo usa BigInt y crypto.subtle (SHA-512).
const Ed = (() => {
  const P = 2n ** 255n - 19n;
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
  const potencia = (b, e, m = P) => { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
  const inv = (x) => potencia(x, P - 2n);
  const D = mod(-121665n * inv(121666n));
  const GY = mod(4n * inv(5n));
  const GX = (() => {
    const I = potencia(2n, (P - 1n) / 4n);
    const x2 = mod((GY * GY - 1n) * inv(D * GY * GY + 1n));
    let x = potencia(x2, (P + 3n) / 8n);
    if (mod(x * x - x2) !== 0n) x = mod(x * I);
    if (x & 1n) x = P - x;
    return x;
  })();
  const G = [GX, GY, 1n, mod(GX * GY)];
  function sumar(a, b) {
    const [x1, y1, z1, t1] = a, [x2, y2, z2, t2] = b;
    const A = mod((y1 - x1) * (y2 - x2)), B = mod((y1 + x1) * (y2 + x2));
    const C = mod(2n * t1 * t2 * D), Dd = mod(2n * z1 * z2);
    const E = B - A, F = Dd - C, Gg = Dd + C, H = B + A;
    return [mod(E * F), mod(Gg * H), mod(F * Gg), mod(E * H)];
  }
  function por(s, p) {
    let q = [0n, 1n, 1n, 0n];
    while (s > 0n) { if (s & 1n) q = sumar(q, p); p = sumar(p, p); s >>= 1n; }
    return q;
  }
  function comprimir(p) {
    const zi = inv(p[2]);
    const x = mod(p[0] * zi), y = mod(p[1] * zi);
    const out = new Uint8Array(32);
    let v = y | ((x & 1n) << 255n);
    for (let i = 0; i < 32; i++) { out[i] = Number(v & 255n); v >>= 8n; }
    return out;
  }
  const aNum = (b) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
  const deNum = (v, n) => { const o = new Uint8Array(n); for (let i = 0; i < n; i++) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
  const unir = (...partes) => { const n = partes.reduce((s, x) => s + x.length, 0); const o = new Uint8Array(n); let k = 0; for (const x of partes) { o.set(x, k); k += x.length; } return o; };
  const sha512 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-512", b));
  async function expandir(semilla) {
    const h = await sha512(semilla);
    const a = h.slice(0, 32);
    a[0] &= 248; a[31] &= 127; a[31] |= 64;
    return { a: aNum(a), prefijo: h.slice(32) };
  }
  async function publica(semilla) {
    const { a } = await expandir(semilla);
    return comprimir(por(a, G));
  }
  async function firmar(semilla, mensaje) {
    const { a, prefijo } = await expandir(semilla);
    const A = comprimir(por(a, G));
    const r = mod(aNum(await sha512(unir(prefijo, mensaje))), L);
    const R = comprimir(por(r, G));
    const k = mod(aNum(await sha512(unir(R, A, mensaje))), L);
    const S = mod(r + k * a, L);
    return unir(R, deNum(S, 32));
  }
  return { publica, firmar, unir };
})();
if (typeof module !== "undefined") module.exports = Ed;
