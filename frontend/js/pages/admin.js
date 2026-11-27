/**
 * Users & Audit page — wired to NidsApi. Admin-only.
 * All mock numbers labelled "Sample data".
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAdmin()) return;

  let currentTargetUser = '';

  /* ── Utilities ──────────────────────────────────────────────────── */
  function showToast(msg) {
    if (window.NidsUI) window.NidsUI.showToast(msg);
  }

  function escTxt(v) {
    if (v == null) return '';
    return String(v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  /* ── Tab switching ──────────────────────────────────────────────── */
  const usersTabBtn  = document.getElementById('nav-tab-users');
  const auditTabBtn  = document.getElementById('nav-tab-audit');
  const usersContent = document.getElementById('tab-users-content');
  const auditContent = document.getElementById('tab-audit-content');

  function switchMainTab(tab) {
    if (!usersContent || !auditContent || !usersTabBtn || !auditTabBtn) return;
    const isUsers = tab === 'users';
    usersContent.classList.toggle('hidden', !isUsers);
    auditContent.classList.toggle('hidden', isUsers);
    usersTabBtn.className = isUsers
      ? 'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2'
      : 'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';
    auditTabBtn.className = !isUsers
      ? 'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2'
      : 'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';
  }

  document.querySelectorAll('[data-admin-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.adminTab));
  });

  /* ── Add-User drawer ────────────────────────────────────────────── */
  function openDrawer()  { switchMainTab('users'); const d = document.getElementById('drawer-add-user'); if (d) d.classList.remove('hidden'); }
  function closeDrawer() { const d = document.getElementById('drawer-add-user'); if (d) d.classList.add('hidden'); }

  document.querySelectorAll('[data-open-drawer]').forEach((btn) => btn.addEventListener('click', openDrawer));
  document.querySelectorAll('[data-close-drawer]').forEach((el) => el.addEventListener('click', closeDrawer));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeDrawer(); closeDisableModal(); } });

  /* ── Disable-User modal ─────────────────────────────────────────── */
  function promptDisableUser(username) {
    currentTargetUser = username;
    const label = document.getElementById('disable-target-name');
    if (label) label.textContent = username;
    const modal = document.getElementById('modal-disable-user');
    if (modal) modal.classList.remove('hidden');
  }
  function closeDisableModal() {
    const modal = document.getElementById('modal-disable-user');
    if (modal) modal.classList.add('hidden');
  }

  document.querySelectorAll('[data-close-disable-modal]').forEach((el) => el.addEventListener('click', closeDisableModal));

  const btnConfirmDisable = document.getElementById('btn-confirm-disable');
  if (btnConfirmDisable) {
    btnConfirmDisable.addEventListener('click', async () => {
      closeDisableModal();
      showToast('User ' + currentTargetUser + ' disabled (Sample data).');
      await loadUsers();
    });
  }

  /* ── Password toggle ────────────────────────────────────────────── */
  const btnTogglePwd = document.getElementById('btn-toggle-form-pwd');
  if (btnTogglePwd) {
    btnTogglePwd.addEventListener('click', () => {
      const p = document.getElementById('form-password');
      if (p) p.type = p.type === 'password' ? 'text' : 'password';
    });
  }

  /* ── Add-User form submit ───────────────────────────────────────── */
  const addUserForm = document.getElementById('add-user-form');
  if (addUserForm) {
    addUserForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = document.getElementById('form-username')?.value || 'user';
      const email    = document.getElementById('form-email')?.value    || '';
      const role     = document.getElementById('form-role')?.value     || 'Analyst';
      try {
        await window.NidsApi.createUser({ username, email, role });
        closeDrawer();
        showToast('Account ' + username + ' created (Sample data).');
        await loadUsers();
      } catch (_) {
        showToast('Could not create user. Please try again.');
      }
    });
  }

  /* ── User search / filter ───────────────────────────────────────── */
  function filterUserTable() {
    const q = (document.getElementById('user-search-input')?.value || '').toLowerCase();
    let visible = 0;
    document.querySelectorAll('#user-rows-body tr').forEach((row) => {
      const show = row.innerText.toLowerCase().includes(q);
      row.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    const empty = document.getElementById('users-empty-state');
    if (empty) empty.classList.toggle('hidden', visible !== 0);
  }

  function resetUserFilter() {
    const s = document.getElementById('user-search-input');
    if (s) s.value = '';
    filterUserTable();
  }

  document.getElementById('user-search-input')?.addEventListener('keyup', filterUserTable);
  document.getElementById('btn-reset-user-filter')?.addEventListener('click', resetUserFilter);

  /* ── Render users table ─────────────────────────────────────────── */
  function roleBadge(role) {
    if (role === 'Admin') return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#F4F3FF] text-[#5B21B6] font-label-sm text-label-sm">Admin</span>';
    return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#EFF6FF] text-[#1D4ED8] font-label-sm text-label-sm">Analyst</span>';
  }
  function statusBadge(status) {
    if (status === 'Active') return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#ECFDF5] text-[#065F46] font-label-sm text-label-sm">Active</span>';
    return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#FEF3F2] text-[#B42318] font-label-sm text-label-sm">Inactive</span>';
  }

  async function loadUsers() {
    if (!window.NidsApi) return;
    const tbody = document.getElementById('user-rows-body');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const users = await window.NidsApi.getUsers();
      tbody.innerHTML = '';
      (users || []).forEach((u) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.dataset.username = u.username || u.email || '';
        tr.innerHTML = `
          <td class="px-4 py-3">
            <div class="flex items-center gap-2.5">
              <div class="w-7 h-7 rounded-full bg-primary-container flex items-center justify-center text-on-primary font-semibold text-[11px] select-none">
                ${escTxt((u.name || u.username || '?')[0].toUpperCase())}
              </div>
              <div class="flex flex-col leading-tight">
                <span class="text-on-surface font-medium">${escTxt(u.name || u.username)}</span>
                <span class="text-tertiary font-code-sm text-code-sm">${escTxt(u.email)}</span>
              </div>
            </div>
          </td>
          <td class="px-3 py-3">${roleBadge(u.role)}</td>
          <td class="px-3 py-3">${statusBadge(u.status || 'Active')}</td>
          <td class="px-3 py-3 font-code-sm text-code-sm text-tertiary">${escTxt(u.lastLogin || '—')}</td>
          <td class="px-3 py-3 font-code-sm text-code-sm text-tertiary">${escTxt(u.mfa || 'OTP')}</td>
          <td class="px-4 py-3 text-right">
            <div class="inline-flex items-center gap-1">
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="edit" data-username="${escTxt(u.username || u.email)}">Edit</button>
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="reset" data-username="${escTxt(u.username || u.email)}">Reset pwd</button>
              ${u.status === 'Inactive'
                ? `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="enable" data-username="${escTxt(u.username || u.email)}">Enable</button>`
                : `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#B42318]" data-user-action="disable" data-username="${escTxt(u.username || u.email)}">Disable</button>`
              }
            </div>
          </td>`;
        tbody.appendChild(tr);
      });

      // Wire action buttons
      tbody.querySelectorAll('[data-user-action]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const action   = btn.dataset.userAction;
          const username = btn.dataset.username || '';
          if (action === 'edit')    showToast('Editing user ' + username + ' (Sample data).');
          else if (action === 'reset')   showToast('Password reset for ' + username + ' (Sample data).');
          else if (action === 'disable') promptDisableUser(username);
          else if (action === 'enable')  showToast('User ' + username + ' re-enabled (Sample data).');
        });
      });

      filterUserTable();
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-6 text-center text-tertiary">Could not load users.</td></tr>';
    }
  }

  /* ── Render audit log table ─────────────────────────────────────── */
  function auditSeverityBadge(severity) {
    const cls = {
      High:   'bg-[#FEF3F2] text-[#B42318]',
      Medium: 'bg-[#FFFAEB] text-[#92400E]',
      Low:    'bg-[#ECFDF5] text-[#065F46]',
    }[severity] || 'bg-surface-container text-on-surface-variant';
    return `<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] font-label-sm text-label-sm ${cls}">${escTxt(severity || 'Info')}</span>`;
  }

  async function loadAuditLog(filters) {
    if (!window.NidsApi) return;
    const tbody = document.getElementById('audit-table-body');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const logs = await window.NidsApi.getAuditLogs(filters || {});
      tbody.innerHTML = '';
      (logs || []).forEach((entry) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.innerHTML = `
          <td class="px-4 py-2.5 font-code-sm text-code-sm text-tertiary">${escTxt(entry.timestamp || '—')}</td>
          <td class="px-3 py-2.5 text-on-surface font-medium">${escTxt(entry.user || entry.actor || '—')}</td>
          <td class="px-3 py-2.5 text-on-surface-variant">${escTxt(entry.action || '—')}</td>
          <td class="px-3 py-2.5">${auditSeverityBadge(entry.severity)}</td>
          <td class="px-4 py-2.5 font-code-sm text-code-sm text-tertiary">${escTxt(entry.ip || '—')}</td>`;
        tbody.appendChild(tr);
      });
      if (!logs || logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-8 text-center text-tertiary">No audit entries match the current filter.</td></tr>';
      }
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Could not load audit log.</td></tr>';
    }
  }

  /* ── Audit filters ──────────────────────────────────────────────── */
  const auditFilterAction = document.getElementById('audit-filter-action');
  const auditFilterUser   = document.getElementById('audit-filter-user');

  function applyAuditFilters() {
    const action = auditFilterAction ? auditFilterAction.value : 'ALL';
    const user   = auditFilterUser   ? auditFilterUser.value   : 'ALL';
    loadAuditLog({ action: action !== 'ALL' ? action : undefined, user: user !== 'ALL' ? user : undefined });
  }
  if (auditFilterAction) auditFilterAction.addEventListener('change', applyAuditFilters);
  if (auditFilterUser)   auditFilterUser.addEventListener('change', applyAuditFilters);

  /* ── Export buttons ─────────────────────────────────────────────── */
  document.getElementById('btn-export-audit')?.addEventListener('click', () => showToast('Audit log CSV exported (Sample data).'));
  document.getElementById('btn-export-users')?.addEventListener('click', () => showToast('User list CSV exported (Sample data).'));

  /* ── Initial load ───────────────────────────────────────────────── */
  loadUsers();
  loadAuditLog();
});
