// Run with: node web/demo.mjs
import { readFile } from "node:fs/promises";
const file = new URL("../target/wasm32-unknown-unknown/release/mlkem.wasm", import.meta.url);
const { instance } = await WebAssembly.instantiate(await readFile(file));
const x = instance.exports;
const EK = 1184, DK = 2400, CT = 1088;
const mem = () => new Uint8Array(x.memory.buffer, x.buffer(), 8192);
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

mem().set(random(64));
x.kem_keygen();
const ek = mem().slice(0, EK), dk = mem().slice(EK, EK + DK);

mem().set(ek); mem().set(random(32), EK);
if (x.kem_encaps()) throw new Error("encaps failed");
const k1 = mem().slice(0, 32), ct = mem().slice(32, 32 + CT);

mem().set(dk); mem().set(ct, DK);
if (x.kem_decaps()) throw new Error("decaps failed");
const k2 = mem().slice(0, 32);

mem().fill(0); // wipe secrets from the shared buffer
console.log("shared secrets match:", k1.every((v, i) => v === k2[i]));
