import { Auth } from './auth.js';
import { Storage } from './storage.js';
import { UI } from './ui.js';
import { generateSecurePassword } from './crypto.js';

const state = {
  masterKey: null,
  cachedBiometricKey: null,
  entries: [],
  otpAccounts: [],
  otpReturnView: 'login',
  otpInterval: null
};

async function init() {
  state.otpAccounts = await Storage.loadOtpAccounts();

  if (!Auth.isConfigured()) {
    UI.showView('view-onboarding', 'Configuración', 'badge-otp');
  } else {
    showLogin();
  }

  bindEvents();
}

function showLogin() {
  const meta = Storage.getMeta();
  const bioBtn = document.getElementById('btn-biometric');
  bioBtn.classList.toggle('hidden', !meta?.biometricEnabled);
  UI.showView('view-login', 'Bloqueado', 'badge-locked');
}

function openVault() {
  UI.showView('view-vault', 'Desbloqueado', 'badge-unlocked');
  renderVaultList();
}

function renderVaultList() {
  const filter = document.getElementById('vault-search').value;
  UI.renderVault(state.entries, filter, {
    onCopy: (text) => copyText(text, 'Contraseña copiada'),
    onEdit: (item) => openEntryModal(item),
    onDelete: async (id) => {
      state.entries = state.entries.filter((e) => e.id !== id);
      await Storage.saveVault(state.masterKey, state.entries);
      renderVaultList();
      UI.toast('Credencial eliminada');
    }
  });
}

function openOtp(returnTo) {
  state.otpReturnView = returnTo;
  UI.showView('view-otp', 'OTP Aislado', 'badge-otp');
  refreshOtp();
  clearInterval(state.otpInterval);
  state.otpInterval = setInterval(refreshOtp, 1000);
}

async function refreshOtp() {
  await UI.renderOtpList(state.otpAccounts, {
    onCopy: (code) => copyText(code, 'Código OTP copiado'),
    onDelete: async (id) => {
      state.otpAccounts = state.otpAccounts.filter((a) => a.id !== id);
      await Storage.saveOtpAccounts(state.otpAccounts);
      refreshOtp();
      UI.toast('Cuenta OTP eliminada');
    }
  });
}

function openEntryModal(item = null) {
  document.getElementById('modal-entry-title').textContent = item ? 'Editar Credencial' : 'Nueva Credencial';
  document.getElementById('entry-id').value = item?.id || '';
  document.getElementById('entry-title').value = item?.title || '';
  document.getElementById('entry-username').value = item?.username || '';
  document.getElementById('entry-password').value = item?.password || '';
  document.getElementById('modal-entry').classList.remove('hidden');
}

function updateGenerator() {
  const length = Number(document.getElementById('gen-length').value);
  document.getElementById('gen-len-val').textContent = length;
  const { password, entropy } = generateSecurePassword({
    length,
    upper: document.getElementById('gen-upper').checked,
    lower: document.getElementById('gen-lower').checked,
    num: document.getElementById('gen-num').checked,
    sym: document.getElementById('gen-sym').checked
  });
  document.getElementById('gen-output').textContent = password;
  document.getElementById('gen-entropy').textContent = entropy;
}

async function copyText(text, msg) {
  try {
    await navigator.clipboard.writeText(text);
    UI.toast(msg);
  } catch {
    UI.toast('No se pudo copiar');
  }
}

function bindEvents() {
  // Onboarding
  document.getElementById('form-onboarding').onsubmit = async (e) => {
    e.preventDefault();
    const password = document.getElementById('ob-password').value;
    const confirm = document.getElementById('ob-password-confirm').value;
    if (password !== confirm) return UI.toast('Las contraseñas no coinciden');

    state.masterKey = await Auth.setup({
      password,
      q1: document.getElementById('ob-q1').value,
      a1: document.getElementById('ob-a1').value,
      q2: document.getElementById('ob-q2').value,
      a2: document.getElementById('ob-a2').value,
      biometricEnabled: document.getElementById('ob-biometric').checked
    });
    state.cachedBiometricKey = state.masterKey;
    state.entries = [];
    UI.toast('Bóveda creada con éxito');
    openVault();
  };

  // Login
  document.getElementById('form-login').onsubmit = async (e) => {
    e.preventDefault();
    try {
      const pw = document.getElementById('login-password').value;
      const res = await Auth.verifyAndUnlock(pw);
      state.masterKey = res.masterKey;
      state.cachedBiometricKey = res.masterKey;
      state.entries = res.entries;
      document.getElementById('login-password').value = '';
      openVault();
    } catch (err) {
      UI.toast(err.message);
    }
  };

  // Huella
  document.getElementById('btn-biometric').onclick = async () => {
    try {
      const res = await Auth.unlockWithBiometric(state.cachedBiometricKey);
      state.masterKey = res.masterKey;
      state.entries = res.entries;
      UI.toast('Huella verificada');
      openVault();
    } catch (err) {
      UI.toast(err.message);
    }
  };

  // Recuperación
  document.getElementById('btn-go-recovery').onclick = () => {
    const meta = Storage.getMeta();
    document.getElementById('rec-q1-label').textContent = meta.questions[0].q;
    document.getElementById('rec-q2-label').textContent = meta.questions[1].q;
    document.getElementById('recovery-lockout').classList.add('hidden');
    UI.showView('view-recovery', 'Recuperación', 'badge-locked');
  };
  document.getElementById('btn-recovery-back').onclick = showLogin;

  document.getElementById('form-recovery').onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('recovery-lockout');
    try {
      state.masterKey = await Auth.recoverWithQuestions(
        document.getElementById('rec-a1').value,
        document.getElementById('rec-a2').value,
        document.getElementById('rec-new-password').value
      );
      state.cachedBiometricKey = state.masterKey;
      state.entries = [];
      errEl.classList.add('hidden');
      UI.toast('Contraseña restablecida');
      openVault();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  };

  // Navegación OTP
  document.getElementById('btn-open-otp-guest').onclick = () => openOtp('login');
  document.getElementById('btn-open-otp-auth').onclick = () => openOtp('vault');
  document.getElementById('btn-otp-back').onclick = () => {
    clearInterval(state.otpInterval);
    state.otpReturnView === 'vault' ? openVault() : showLogin();
  };

  document.getElementById('form-add-otp').onsubmit = async (e) => {
    e.preventDefault();
    const issuer = document.getElementById('otp-issuer').value.trim();
    const account = document.getElementById('otp-account').value.trim();
    const secret = document.getElementById('otp-secret').value.trim().toUpperCase();

    state.otpAccounts.push({ id: crypto.randomUUID(), issuer, account, secret });
    await Storage.saveOtpAccounts(state.otpAccounts);
    e.target.reset();
    refreshOtp();
    UI.toast('Cuenta OTP guardada');
  };

  // CRUD Bóveda
  document.getElementById('vault-search').oninput = renderVaultList;
  document.getElementById('btn-new-entry').onclick = () => openEntryModal();
  document.getElementById('btn-cancel-entry').onclick = () => document.getElementById('modal-entry').classList.add('hidden');
  document.getElementById('btn-inline-gen').onclick = () => {
    document.getElementById('entry-password').value = generateSecurePassword({ length: 20 }).password;
  };

  document.getElementById('form-entry').onsubmit = async (e) => {
    e.preventDefault();
    const id = document.getElementById('entry-id').value;
    const payload = {
      id: id || crypto.randomUUID(),
      title: document.getElementById('entry-title').value.trim(),
      username: document.getElementById('entry-username').value.trim(),
      password: document.getElementById('entry-password').value
    };

    if (id) {
      state.entries = state.entries.map((item) => (item.id === id ? payload : item));
    } else {
      state.entries.push(payload);
    }

    await Storage.saveVault(state.masterKey, state.entries);
    document.getElementById('modal-entry').classList.add('hidden');
    renderVaultList();
    UI.toast('Guardado y cifrado (AES-256-GCM)');
  };

  // Bloquear
  document.getElementById('btn-lock').onclick = () => {
    state.masterKey = null;
    state.entries = [];
    showLogin();
    UI.toast('Bóveda bloqueada');
  };

  // Generador
  document.getElementById('btn-open-generator').onclick = () => {
    updateGenerator();
    document.getElementById('modal-generator').classList.remove('hidden');
  };
  document.getElementById('btn-gen-close').onclick = () => document.getElementById('modal-generator').classList.add('hidden');
  document.getElementById('btn-gen-refresh').onclick = updateGenerator;
  document.getElementById('btn-gen-copy').onclick = () => copyText(document.getElementById('gen-output').textContent, 'Contraseña copiada');
  ['gen-length', 'gen-upper', 'gen-lower', 'gen-num', 'gen-sym'].forEach((id) => {
    document.getElementById(id).addEventListener('input', updateGenerator);
  });
}

init();
