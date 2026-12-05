import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const distDir = resolve("dist");
mkdirSync(distDir, { recursive: true });

const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Pit-Viper</title>
  </head>
  <body>
    <main>
      <h1>Pit-Viper</h1>
      <p>M0 placeholder UI embedded via embed.FS.</p>
    </main>
  </body>
</html>
`;

writeFileSync(resolve(distDir, "index.html"), html, "utf8");
