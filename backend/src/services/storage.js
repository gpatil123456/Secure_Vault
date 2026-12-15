import fs from 'node:fs/promises';
import path from 'node:path';
const root = path.resolve(process.env.STORAGE_DIR || './storage');
export async function saveChunk(fileId, index, buffer) {
  const dir = path.join(root, String(fileId));
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, `${index}.bin`), buffer, { flag: 'w' });
}
export async function readChunk(fileId, index) {
  return fs.readFile(path.join(root, String(fileId), `${index}.bin`));
}
export async function removeFile(fileId) {
  await fs.rm(path.join(root, String(fileId)), { recursive: true, force: true });
}
