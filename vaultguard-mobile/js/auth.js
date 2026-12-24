import { CONFIG } from './config.js';
import { randomBytes, toBase64, fromBase64, deriveMasterKey, createVerifier, sha256Hex } from './crypto.js';
import { Storage } from './storage.js';

export const Auth = {
  isConfigured() {
    return Storage.getMeta() !== null;
  },

  async setup({ password, q1, a1, q2, a2, biometricEnabled }) {
    const salt = randomBytes(CONFIG.CRYPTO.SALT_LENGTH);
    const verifier = await createVerifier(password, salt);
    const a1Hash = await sha256Hex(a1);
    const a2Hash = await sha256Hex(a2);

    const meta = {
      salt: toBase64(salt),
      verifier,
      biometricEnabled,
      questions: [
        { q: q1, hash: a1Hash },
        { q: q2, hash: a2Hash }
      ]
    };

    Storage.saveMeta(meta);
    const masterKey = await deriveMasterKey(password, salt);
    await Storage.saveVault(masterKey, []);
    return masterKey;
  },

  async verifyAndUnlock(password) {
    const meta = Storage.getMeta();
    if (!meta) throw new Error('Bóveda no configurada.');

    const salt = fromBase64(meta.salt);
    const verifier = await createVerifier(password, salt);
    if (verifier !== meta.verifier) {
      throw new Error('Contraseña maestra incorrecta.');
    }

    const masterKey = await deriveMasterKey(password, salt);
    const entries = await Storage.loadVault(masterKey);
    return { masterKey, entries };
  },

  // En móvil nativo se reemplaza por BiometricPrompt + Android Keystore / iOS Keychain
  async unlockWithBiometric(cachedDemoKey) {
    const meta = Storage.getMeta();
    if (!meta || !meta.biometricEnabled) {
      throw new Error('Biometría no habilitada.');
    }
    if (!cachedDemoKey) {
      throw new Error('Por seguridad, ingresa tu contraseña maestra la primera vez tras recargar.');
    }
    const entries = await Storage.loadVault(cachedDemoKey);
    return { masterKey: cachedDemoKey, entries };
  },

  async recoverWithQuestions(a1, a2, newPassword) {
    const now = Date.now();
    const lock = Storage.getLockout();
    if (lock.lockedUntil > now) {
      const secs = Math.ceil((lock.lockedUntil - now) / 1000);
      throw new Error(`Recuperación bloqueada. Espera ${secs}s.`);
    }

    const meta = Storage.getMeta();
    const h1 = await sha256Hex(a1);
    const h2 = await sha256Hex(a2);

    if (h1 !== meta.questions[0].hash || h2 !== meta.questions[1].hash) {
      const attempts = lock.attempts + 1;
      const lockedUntil = attempts >= CONFIG.RECOVERY.MAX_ATTEMPTS ? now + CONFIG.RECOVERY.LOCKOUT_MS : 0;
      Storage.saveLockout({ attempts: lockedUntil ? 0 : attempts, lockedUntil });
      throw new Error(
        lockedUntil
          ? 'Límite de intentos alcanzado. Bloqueado por 60 segundos.'
          : `Respuestas incorrectas (${attempts}/${CONFIG.RECOVERY.MAX_ATTEMPTS}).`
      );
    }

    Storage.saveLockout({ attempts: 0, lockedUntil: 0 });
    const newSalt = randomBytes(CONFIG.CRYPTO.SALT_LENGTH);
    meta.salt = toBase64(newSalt);
    meta.verifier = await createVerifier(newPassword, newSalt);
    Storage.saveMeta(meta);

    const newKey = await deriveMasterKey(newPassword, newSalt);
    await Storage.saveVault(newKey, []);
    return newKey;
  }
};
