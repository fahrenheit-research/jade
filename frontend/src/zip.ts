import { unzipSync, zipSync, type Unzipped } from "fflate";

/** Folders and file types Jade never needs. Mirrors the server's skip list. */
const SKIP_DIRS = new Set([".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "__pycache__", ".idea",
  ".gradle", ".next", "bin", "obj", ".terraform", ".tox", "coverage", "__MACOSX"]);
const SKIP_EXT = /\.(png|jpe?g|gif|webp|avif|ico|bmp|tiff?|svg|psd|ai|mp3|mp4|mov|avi|mkv|webm|wav|flac|ogg|pdf|docx?|xlsx?|pptx?|zip|gz|tgz|bz2|xz|7z|rar|jar|war|ear|class|o|a|so|dylib|dll|exe|bin|wasm|woff2?|ttf|otf|eot|map|lock|min\.js|min\.css|parquet|onnx|pt|safetensors|gguf|npy|npz|db|sqlite)$/i;
const MAX_FILE = 1_500_000;
export const MAX_SEND = 4.3 * 1024 * 1024; // Vercel functions accept request bodies up to 4.5 MB

export interface Slim { blob: Blob; kept: number; dropped: number; originalBytes: number; sentBytes: number }

/** Unpack the archive in the browser, drop what Jade would skip anyway, and pack the rest again. */
export async function slimZip(file: File): Promise<Slim> {
  const buf = new Uint8Array(await file.arrayBuffer());
  let files: Unzipped;
  try {
    files = unzipSync(buf, {
      filter: (f) => {
        const parts = f.name.replace(/\\/g, "/").split("/");
        if (f.name.endsWith("/")) return false;
        if (parts.slice(0, -1).some((p) => SKIP_DIRS.has(p) || (p.startsWith(".") && p !== "."))) return false;
        if (SKIP_EXT.test(f.name)) return false;
        return f.originalSize <= MAX_FILE;
      },
    });
  } catch {
    throw new Error("That file could not be read as a .zip archive.");
  }
  const total = Object.keys(files).length;
  const zipped = zipSync(files, { level: 6 });
  const blob = new Blob([zipped], { type: "application/zip" });
  return { blob, kept: total, dropped: 0, originalBytes: buf.byteLength, sentBytes: blob.size };
}
