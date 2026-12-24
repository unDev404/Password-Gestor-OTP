import { CONFIG } from './config.js';
import { encryptJSON, decryptJSON, randomBytes, toBase64, fromBase64, importRawAesKey } from './crypto.js';

export const Storage = {
  getMeta() {
    const raw = localStorage.getItem(CONFIG.STORAGE_KEYS.META);
    return raw ? JSON.parse(raw) : null;
  },

  saveMeta(meta) {
    localStorage.setItem(CONFIG.STORAGE_KEYS.META, JSON.stringify(meta));
  },

  async saveVault(masterKey, entries) {
    const encrypted = await encryptJSON(masterKey, entries);
    localStorage.setItem(CONFIG.STORAGE_KEYS.VAULT, JSON.stringify(encrypted));
  },

  async loadVault(masterKey) {
    const raw = localStorage.getItem(CONFIG.STORAGE_KEYS.VAULT);
    if (!raw) return [];
    return decryptJSON(masterKey, JSON.parse(raw));
  },

  // Clave dedicada y aislada para el módulo OTP (no depende de la contraseña maestra)
  async getIsolatedOtpKey() {
    let b64 = localStorage.getItem(CONFIG.STORAGE_KEYS.OTP_KEY);
    if (!b64) {
      const rawKey = randomBytes(32);
      b64 = toBase64(rawKey);
      localStorage.setItem(CONFIG.STORAGE_KEYS.OTP_KEY, b64);
    }
    return importRawAesKey(fromBase64(b64));
  },

  async loadOtpAccounts() {
    const raw = localStorage.getItem(CONFIG.STORAGE_KEYS.OTP_STORE);
    if (!raw) return [];
    const key = await this.getIsolatedOtpKey();
    return decryptJSON(key, JSON.parse(raw));
  },

  async saveOtpAccounts(accounts) {
    const key = await this.getIsolatedOtpKey();
    const encrypted = await encryptJSON(key, accounts);
    localStorage.setItem(CONFIG.STORAGE_KEYS.OTP_STORE, JSON.stringify(encrypted));
  },

  getLockout() {
    const raw = localStorage.getItem(CONFIG.STORAGE_KEYS.LOCKOUT);
    return raw ? JSON.parse(raw) : { attempts: 0, lockedUntil: 0 };
  },

  saveLockout(state) {
    localStorage.setItem(CONFIG.STORAGE_KEYS.LOCKOUT, JSON.stringify(state));
  }
};
