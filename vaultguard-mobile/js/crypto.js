import { CONFIG } from './config.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function fromBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

export async function sha256Hex(text) {
  const normalized = text.trim().toLowerCase();
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(normalized));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function deriveMasterKey(password, saltBytes) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: CONFIG.CRYPTO.PBKDF2_ITERATIONS,
      hash: CONFIG.CRYPTO.HASH
    },
    baseKey,
    { name: 'AES-GCM', length: CONFIG.CRYPTO.AES_KEY_LENGTH },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function createVerifier(password, saltBytes) {
  const material = `${password}:${toBase64(saltBytes)}:vaultguard-verifier`;
  return sha256Hex(material);
}

export async function encryptJSON(key, dataObj) {
  const iv = randomBytes(CONFIG.CRYPTO.IV_LENGTH);
  const plaintext = encoder.encode(JSON.stringify(dataObj));
  const cipherBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
  return {
    iv: toBase64(iv),
    cipher: toBase64(new Uint8Array(cipherBuffer))
  };
}

export async function decryptJSON(key, payload) {
  const iv = fromBase64(payload.iv);
  const cipher = fromBase64(payload.cipher);
  const plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return JSON.parse(decoder.decode(plainBuffer));
}

export async function importRawAesKey(rawBytes) {
  return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export function generateSecurePassword({ length = 20, upper = true, lower = true, num = true, sym = true }) {
  let pool = '';
  if (upper) pool += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (lower) pool += 'abcdefghijklmnopqrstuvwxyz';
  if (num) pool += '0123456789';
  if (sym) pool += '!@#$%^&*()-_=+[]{};:,.?';
  if (!pool) pool = 'abcdefghijklmnopqrstuvwxyz0123456789';

  const random = randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += pool[random[i] % pool.length];
  }
  const entropy = Math.round(length * Math.log2(pool.length));
  return { password: out, entropy };
}
