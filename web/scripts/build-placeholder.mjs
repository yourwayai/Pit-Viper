import { copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

const srcDir = resolve("src");
const distDir = resolve("dist");
mkdirSync(distDir, { recursive: true });

for (const file of ["index.html", "style.css", "app.js"]) {
  copyFileSync(resolve(srcDir, file), resolve(distDir, file));
}
