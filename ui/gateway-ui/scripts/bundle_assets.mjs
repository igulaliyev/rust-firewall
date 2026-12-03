import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const distDir = resolve(rootDir, "dist");
const publicDir = resolve(rootDir, "public");

mkdirSync(distDir, { recursive: true });
copyFileSync(resolve(publicDir, "index.html"), resolve(distDir, "index.html"));
copyFileSync(resolve(publicDir, "styles.css"), resolve(distDir, "styles.css"));
console.log("gateway-ui assets bundled to dist/");
