export const CONFIG = {
  STORAGE_KEYS: {
    META: 'vg_vault_meta',          // Salt, verifier, preguntas de seguridad (hasheadas)
    VAULT: 'vg_encrypted_vault',    // Bóveda principal cifrada con la clave maestra
    OTP_KEY: 'vg_otp_isolated_key', // Clave dedicada (aislada) para el módulo OTP
    OTP_STORE: 'vg_otp_accounts',   // Secretos TOTP cifrados independientemente
    LOCKOUT: 'vg_recovery_lockout'  // Control de intentos fallidos en recuperación
  },
  CRYPTO: {
    PBKDF2_ITERATIONS: 150000,
    HASH: 'SHA-256',
    AES_KEY_LENGTH: 256,
    IV_LENGTH: 12,
    SALT_LENGTH: 16
  },
  RECOVERY: {
    MAX_ATTEMPTS: 3,
    LOCKOUT_MS: 60 * 1000 // 1 minuto de bloqueo para la demo
  }
};
