const enc = new TextEncoder();
const dec = new TextDecoder();
export async function makeIdentity() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
  const publicKey = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateKey = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { publicKey, privateKey };
}
export async function importPrivate(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
}
export async function importPublic(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}
async function deriveWrapKey(privateKey, publicKey) {
  return crypto.subtle.deriveKey({ name: 'ECDH', public: publicKey }, privateKey,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function encryptChunk(fileKey, buffer) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, fileKey, buffer);
  const out = new Uint8Array(iv.length + cipher.byteLength);
  out.set(iv, 0); out.set(new Uint8Array(cipher), iv.length);
  return out;
}
export async function decryptChunk(fileKey, packed) {
  const bytes = new Uint8Array(packed);
  const iv = bytes.slice(0, 12);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, fileKey, bytes.slice(12));
}
export async function createEnvelope(fileKey, recipientPublicJwk) {
  const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
  const recipientPublic = await importPublic(recipientPublicJwk);
  const wrapKey = await deriveWrapKey(ephemeral.privateKey, recipientPublic);
  const raw = await crypto.subtle.exportKey('raw', fileKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, raw);
  return {
    iv: btoa(String.fromCharCode(...iv)),
    ciphertext: btoa(String.fromCharCode(...new Uint8Array(ciphertext))),
    ephemeralPublicKey: await crypto.subtle.exportKey('jwk', ephemeral.publicKey)
  };
}
export async function openEnvelope(envelope, privateJwk) {
  const privateKey = await importPrivate(privateJwk);
  const ephemeralPublic = await importPublic(envelope.ephemeralPublicKey);
  const wrapKey = await deriveWrapKey(privateKey, ephemeralPublic);
  const iv = Uint8Array.from(atob(envelope.iv), c => c.charCodeAt(0));
  const ciphertext = Uint8Array.from(atob(envelope.ciphertext), c => c.charCodeAt(0));
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, ciphertext);
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
export async function fileKeyFromRaw(raw) {
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
export async function exportFileKey(key) { return crypto.subtle.exportKey('raw', key); }
export { enc, dec };
