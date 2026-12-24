import { generateTOTP, getSecondsRemaining } from './totp.js';

export const UI = {
  showView(viewId, badgeText, badgeClass) {
    document.querySelectorAll('.view').forEach((v) => v.classList.add('hidden'));
    document.getElementById(viewId).classList.remove('hidden');

    const badge = document.getElementById('status-badge');
    badge.textContent = badgeText;
    badge.className = `badge ${badgeClass}`;
  },

  toast(message) {
    const el = document.getElementById('toast');
    el.textContent = message;
    el.classList.remove('hidden');
    clearTimeout(this._toastTimer);
    this._toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
  },

  renderVault(entries, filter = '', { onEdit, onDelete, onCopy }) {
    const container = document.getElementById('vault-list');
    container.innerHTML = '';

    const q = filter.trim().toLowerCase();
    const filtered = entries.filter(
      (e) => e.title.toLowerCase().includes(q) || e.username.toLowerCase().includes(q)
    );

    if (filtered.length === 0) {
      container.innerHTML = `<p class="small">No hay credenciales guardadas.</p>`;
      return;
    }

    filtered.forEach((item) => {
      const card = document.createElement('div');
      card.className = 'card';
      card.innerHTML = `
        <div class="card-head">
          <strong>${escapeHtml(item.title)}</strong>
          <span class="small">${escapeHtml(item.username)}</span>
        </div>
        <div class="pwd-text" data-masked="true">••••••••••••</div>
        <div class="card-actions">
          <button class="btn btn-secondary btn-sm btn-toggle">Ver</button>
          <button class="btn btn-secondary btn-sm btn-copy">Copiar</button>
          <button class="btn btn-primary btn-sm btn-edit">Editar</button>
          <button class="btn btn-danger btn-sm btn-delete">Borrar</button>
        </div>
      `;

      const pwdEl = card.querySelector('.pwd-text');
      card.querySelector('.btn-toggle').onclick = (e) => {
        const masked = pwdEl.dataset.masked === 'true';
        pwdEl.textContent = masked ? item.password : '••••••••••••';
        pwdEl.dataset.masked = masked ? 'false' : 'true';
        e.target.textContent = masked ? 'Ocultar' : 'Ver';
      };
      card.querySelector('.btn-copy').onclick = () => onCopy(item.password);
      card.querySelector('.btn-edit').onclick = () => onEdit(item);
      card.querySelector('.btn-delete').onclick = () => onDelete(item.id);

      container.appendChild(card);
    });
  },

  async renderOtpList(accounts, { onDelete, onCopy }) {
    const container = document.getElementById('otp-list');
    container.innerHTML = '';

    const remaining = getSecondsRemaining(30);
    document.getElementById('otp-seconds').textContent = remaining;
    document.getElementById('otp-progress').style.width = `${(remaining / 30) * 100}%`;

    if (accounts.length === 0) {
      container.innerHTML = `<p class="small">Sin cuentas OTP. Agrega una abajo con su clave Base32.</p>`;
      return;
    }

    for (const acc of accounts) {
      const code = await generateTOTP(acc.secret, 30, 6);
      const formatted = `${code.slice(0, 3)} ${code.slice(3)}`;

      const card = document.createElement('div');
      card.className = 'card';
      card.innerHTML = `
        <div class="card-head">
          <div>
            <strong>${escapeHtml(acc.issuer)}</strong>
            <div class="small">${escapeHtml(acc.account)}</div>
          </div>
          <div class="otp-code">${formatted}</div>
        </div>
        <div class="card-actions">
          <button class="btn btn-accent btn-sm btn-copy-otp">Copiar código</button>
          <button class="btn btn-danger btn-sm btn-del-otp">Eliminar</button>
        </div>
      `;
      card.querySelector('.btn-copy-otp').onclick = () => onCopy(code);
      card.querySelector('.btn-del-otp').onclick = () => onDelete(acc.id);
      container.appendChild(card);
    }
  }
};

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (m) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[m]));
}
