// Build modul kripto: bundle crypto-worker.js (beserta hash-wasm) untuk dipakai di browser.
// UI/kerangka extension adalah tanggung jawab anggota tim lain; build ini hanya
// menghasilkan worker kripto yang siap di-instantiate oleh mereka.
import { build, context } from "esbuild";
import { mkdir } from "node:fs/promises";

const WATCH = process.argv.includes("--watch");
const OUT = "dist";

await mkdir(OUT, { recursive: true });

const workerOptions = {
  entryPoints: ["crypto-worker.js"],
  bundle: true,
  format: "esm",
  target: "chrome110",
  outfile: `${OUT}/crypto-worker.bundle.js`,
  logLevel: "info",
};

if (WATCH) {
  const ctx = await context(workerOptions);
  await ctx.watch();
  console.log(`Memantau perubahan -> ${OUT}/crypto-worker.bundle.js`);
} else {
  await mkdir(OUT, { recursive: true });
  await build(workerOptions);
  console.log(`Build selesai -> ${OUT}/crypto-worker.bundle.js`);
}
