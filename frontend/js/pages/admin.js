/**
 * Users & Audit page — wired to NidsApi. Admin-only.
 * All mock numbers labelled "Sample data".
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAdmin()) return;

  let currentTargetUser = '';
  let currentTargetUserId = '';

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
  function promptDisableUser(username, userId) {
    currentTargetUser = username;
    currentTargetUserId = userId || '';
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
      if (currentTargetUserId && window.NidsApi) {
        const res = await window.NidsApi.updateUser(currentTargetUserId, { status: 'Inactive' });
        showToast(res && res.ok ? ('User ' + currentTargetUser + ' disabled.') : ((res && res.error) || 'Failed to disable user.'));
      }
      await loadUsers();
      await loadAuditLog();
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
      const username  = (document.getElementById('form-username')?.value || '').trim();
      const fullname  = (document.getElementById('form-fullname')?.value || username).trim();
      const analystId = (document.getElementById('form-analyst-id')?.value || ('ANL-' + username.toUpperCase())).trim();
      const email     = (document.getElementById('form-email')?.value || (username ? username + '@campus.edu' : '')).trim();
      const password  = document.getElementById('form-password')?.value || '';
      let errBox = document.getElementById('add-user-error');
      if (!errBox) {
        errBox = document.createElement('div');
        errBox.id = 'add-user-error';
        errBox.className = 'hidden p-2.5 rounded border border-[#FECDCA] bg-[#FEF3F2] text-[#B42318] text-[12px] font-medium';
        addUserForm.prepend(errBox);
      }
      errBox.classList.add('hidden');
      try {
        const res = await window.NidsApi.createAnalyst({
          username,
          fullName: fullname,
          analystId,
          email,
          password,
          confirmPassword: password,
          status: 'ACTIVE',
        });
        if (!res || !res.ok) {
          const msg = (res && res.error) || 'Could not create user.';
          errBox.textContent = msg;
          errBox.classList.remove('hidden');
          showToast(msg);
          return;
        }
        closeDrawer();
        addUserForm.reset();
        const searchInput = document.getElementById('user-search-input');
        if (searchInput) searchInput.value = '';
        showToast('Analyst ' + fullname + ' created.');
        await loadUsers();
        await loadAuditLog();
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
    const countBadge = document.getElementById('tab-users-count');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const res = await window.NidsApi.getUsers();
      const users = (res && res.ok && Array.isArray(res.data)) ? res.data : [];
      if (countBadge) countBadge.textContent = String(users.length);
      const footerCount = document.getElementById('users-footer-count');
      if (footerCount) footerCount.textContent = 'Displaying ' + users.length + ' managed principal record' + (users.length === 1 ? '' : 's');
      const auditUserSel = document.getElementById('audit-filter-user');
      if (auditUserSel) {
        const prevVal = auditUserSel.value || 'ALL';
        auditUserSel.innerHTML = '<option value="ALL">All Users</option>' + users.map((u) =>
          `<option value="${escTxt(u.username || u.name || u.email)}">${escTxt(u.username || u.name || u.email)} (${escTxt(u.name || u.role)})</option>`
        ).join('');
        if ([...auditUserSel.options].some((o) => o.value === prevVal)) auditUserSel.value = prevVal;
      }
      tbody.innerHTML = '';
      users.forEach((u) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.dataset.username = u.username || u.email || '';
        tr.innerHTML = `
          <td class="px-4 py-3">
            <div class="flex items-center gap-2.5">
              <div class="w-7 h-7 rounded-full bg-primary-container flex items-center justify-center text-on-primary font-semibold text-[11px] select-none shrink-0">
                ${escTxt((u.name || u.username || '?')[0].toUpperCase())}
              </div>
              <div class="flex flex-col leading-tight">
                <span class="text-on-surface font-medium">${escTxt(u.name || u.username)}</span>
                <span class="text-tertiary text-[12px]">@${escTxt(u.username || '')}${u.analystId ? ' · ' + escTxt(u.analystId) : ''} · ${escTxt(u.email)}</span>
              </div>
            </div>
          </td>
          <td class="px-3 py-3">
            ${roleBadge(u.role)}
            ${u.role === 'Analyst' ? `<div class="text-[11px] text-tertiary mt-1">${escTxt(u.incidentsAssigned || 0)} incidents · ${escTxt(u.tasksAssigned || 0)} tasks</div>` : ''}
          </td>
          <td class="px-3 py-3">
            ${statusBadge(u.status || 'Active')}
            ${u.role === 'Analyst' ? `<div class="text-[11px] mt-1 ${u.online ? 'text-[#027A48] font-medium' : 'text-tertiary'}">${u.online ? 'ONLINE' : 'OFFLINE'}</div>` : ''}
          </td>
          <td class="px-3 py-3 text-[12px] text-tertiary">
            <div>In: ${escTxt(u.lastLogin || '—')}</div>
            <div>Out: ${escTxt(u.lastLogoutAt || '—')}</div>
          </td>
          <td class="px-3 py-3 text-[13px] text-tertiary">${escTxt(u.mfa || (u.mfaEnabled ? 'OTP' : 'Disabled'))}</td>
          <td class="px-4 py-3 text-right">
            <div class="inline-flex items-center gap-1">
              ${u.role === 'Analyst' ? `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#1D4ED8]" data-user-action="monitor" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Monitor</button>` : ''}
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="edit" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Edit</button>
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="reset" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Reset pwd</button>
              ${u.status === 'Inactive'
                ? `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#027A48]" data-user-action="enable" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Enable</button>`
                : `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#B42318]" data-user-action="disable" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Disable</button>`
              }
            </div>
          </td>`;
        tbody.appendChild(tr);
      });

      // Wire action buttons
      tbody.querySelectorAll('[data-user-action]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const action   = btn.dataset.userAction;
          const userId   = btn.dataset.userid || '';
          const username = btn.dataset.username || '';
          if (action === 'monitor') {
            openAnalystDetail(userId);
          } else if (action === 'edit') {
            const newName = window.prompt('Update full name for ' + username + ':', username);
            if (newName && newName.trim()) {
              const res = await window.NidsApi.updateUser(userId, { name: newName.trim() });
              showToast(res && res.ok ? ('Updated ' + newName.trim() + '.') : ((res && res.error) || 'Update failed.'));
              await loadUsers();
              await loadAuditLog();
            }
          } else if (action === 'reset') {
            const res = await window.NidsApi.resetAnalystPassword(userId);
            if (res && res.ok && res.data && res.data.temporaryPassword) {
              showToast('Temporary password for ' + username + ': ' + res.data.temporaryPassword);
            } else {
              await window.NidsApi.resetUserPassword(userId);
              showToast('Password reset link issued for ' + username + '.');
            }
            loadAuditLog();
          } else if (action === 'disable') {
            promptDisableUser(username, userId);
          } else if (action === 'enable') {
            await window.NidsApi.updateUser(userId, { status: 'Active' });
            showToast('User ' + username + ' re-enabled.');
            await loadUsers();
            await loadAuditLog();
          }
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
    const countBadge = document.getElementById('tab-audit-count');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const res = await window.NidsApi.getAuditLogs(filters || {});
      const logs = (res && res.ok && Array.isArray(res.data)) ? res.data : [];
      if (countBadge && (!filters || (!filters.action && !filters.user))) {
        countBadge.textContent = String(logs.length);
      }
      tbody.innerHTML = '';
      logs.forEach((entry) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.innerHTML = `
          <td class="px-4 py-2.5 text-[13px] text-tertiary whitespace-nowrap">${escTxt((entry.timestamp || '—').replace('T', ' ').slice(0, 19))}</td>
          <td class="px-3 py-2.5 text-on-surface font-medium whitespace-nowrap">${escTxt(entry.user || entry.actor || '—')}</td>
          <td class="px-3 py-2.5 text-on-surface-variant">${escTxt(entry.action || '—')} ${entry.target ? '<span class="font-mono-custom text-[12px] text-tertiary">(' + escTxt(entry.target) + ')</span>' : ''}</td>
          <td class="px-3 py-2.5">${auditSeverityBadge(entry.severity)}</td>
          <td class="px-4 py-2.5 font-mono-custom text-[13px] text-tertiary whitespace-nowrap">${escTxt(entry.ip || '—')}</td>`;
        tbody.appendChild(tr);
      });
      if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-8 text-center text-tertiary">No audit entries match the current filter.</td></tr>';
      }
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Could not load audit log.</td></tr>';
    }
  }

  /* ── Audit filters ──────────────────────────────────────────────── */
  const auditFilterAction = document.getElementById('audit-filter-action');
  const auditFilterUser   = document.getElementById('audit-filter-user');
  const auditFilterTime   = document.getElementById('audit-filter-timeframe');
  const auditFilterFrom   = document.getElementById('audit-filter-from');
  const auditFilterTo     = document.getElementById('audit-filter-to');

  function timeframeFromIso(tf) {
    const map = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 };
    if (!map[tf]) return undefined;
    return new Date(Date.now() - map[tf]).toISOString().slice(0, 19) + 'Z';
  }

  function currentAuditFilters() {
    const action = auditFilterAction ? auditFilterAction.value : 'ALL';
    const user   = auditFilterUser   ? auditFilterUser.value   : 'ALL';
    const tf     = auditFilterTime   ? auditFilterTime.value   : 'ALL';
    const fromVal = auditFilterFrom  ? auditFilterFrom.value   : '';
    const toVal   = auditFilterTo    ? auditFilterTo.value     : '';
    const out = {};
    if (action !== 'ALL') out.action = action;
    if (user !== 'ALL') out.user = user;
    if (fromVal) out.from = new Date(fromVal + 'T00:00:00').toISOString().slice(0, 19) + 'Z';
    else {
      const tfIso = timeframeFromIso(tf);
      if (tfIso) out.from = tfIso;
    }
    if (toVal) out.to = new Date(toVal + 'T23:59:59').toISOString().slice(0, 19) + 'Z';
    return out;
  }

  function applyAuditFilters() {
    loadAuditLog(currentAuditFilters());
  }
  if (auditFilterAction) auditFilterAction.addEventListener('change', applyAuditFilters);
  if (auditFilterUser)   auditFilterUser.addEventListener('change', applyAuditFilters);
  if (auditFilterTime)   auditFilterTime.addEventListener('change', applyAuditFilters);
  if (auditFilterFrom)   auditFilterFrom.addEventListener('change', applyAuditFilters);
  if (auditFilterTo)     auditFilterTo.addEventListener('change', applyAuditFilters);

  /* ── Analyst Monitoring Detail Modal ────────────────────────────── */
  const analystModal = document.getElementById('modal-analyst-detail');
  document.querySelectorAll('[data-close-analyst-modal]').forEach((el) => {
    el.addEventListener('click', () => analystModal && analystModal.classList.add('hidden'));
  });

  async function openAnalystDetail(userId) {
    if (!analystModal || !window.NidsApi) return;
    analystModal.classList.remove('hidden');
    const titleEl = document.getElementById('analyst-detail-title');
    const subEl = document.getElementById('analyst-detail-subtitle');
    const statsEl = document.getElementById('analyst-detail-stats');
    const assignBody = document.getElementById('analyst-detail-assignments');
    const sessBody = document.getElementById('analyst-detail-sessions');
    const actBody = document.getElementById('analyst-detail-activity');
    if (titleEl) titleEl.textContent = 'Loading analyst…';

    const [pRes, stRes, seRes, acRes] = await Promise.all([
      window.NidsApi.getAnalyst(userId),
      window.NidsApi.getAnalystStatistics(userId),
      window.NidsApi.getAnalystSessions(userId),
      window.NidsApi.getAnalystActivity(userId, { page: 1, pageSize: 15 }),
    ]);
    if (pRes && pRes.ok && pRes.data) {
      const p = pRes.data;
      if (titleEl) titleEl.textContent = (p.name || p.username) + ' (' + (p.analystId || p.id) + ')';
      if (subEl) subEl.textContent = p.email + ' · ' + p.status + ' · ' + (p.presence || 'OFFLINE') + ' · Last login: ' + (p.lastLogin || '—') + ' · Last logout: ' + (p.lastLogoutAt || '—');
      if (assignBody) {
        const incRows = (p.assignedIncidents || []).map((i) => `
          <tr>
            <td class="px-3 py-2 font-mono font-semibold">${escTxt(i.incident_code)}</td>
            <td class="px-3 py-2">${escTxt(i.title)}</td>
            <td class="px-3 py-2">Incident</td>
            <td class="px-3 py-2">${escTxt(i.priority)}</td>
            <td class="px-3 py-2">${escTxt(i.status)}</td>
            <td class="px-3 py-2">${escTxt(i.due_at || '—')}</td>
          </tr>`);
        const tskRows = (p.assignedTasks || []).map((t) => `
          <tr>
            <td class="px-3 py-2 font-mono">${escTxt(t.incident_code)}</td>
            <td class="px-3 py-2">${escTxt(t.title)}</td>
            <td class="px-3 py-2">Task</td>
            <td class="px-3 py-2">—</td>
            <td class="px-3 py-2">${escTxt(t.status)}</td>
            <td class="px-3 py-2">${escTxt(t.due_at || '—')}</td>
          </tr>`);
        const combined = incRows.concat(tskRows);
        assignBody.innerHTML = combined.length ? combined.join('') : '<tr><td colspan="6" class="px-3 py-4 text-center text-tertiary">No incidents or tasks assigned yet.</td></tr>';
      }
    }
    if (statsEl && stRes && stRes.ok && stRes.data) {
      const s = stRes.data;
      const cards = [
        ['Assigned', s.incidentsAssigned], ['Handled', s.incidentsHandled], ['Completed', s.incidentsCompleted],
        ['Pending', s.incidentsPending], ['In Progress', s.incidentsInProgress], ['Overdue', s.incidentsOverdue],
        ['Responses', s.responsesSubmitted], ['Tasks Assigned', s.tasksAssigned], ['Tasks Done', s.tasksCompleted], ['Tasks Pending', s.tasksPending],
      ];
      statsEl.innerHTML = cards.map(([lbl, val]) =>
        `<div class="p-2.5 rounded border border-outline-variant bg-surface"><div class="text-[11px] text-secondary">${escTxt(lbl)}</div><div class="text-[16px] font-semibold text-on-surface">${escTxt(val ?? 0)}</div></div>`
      ).join('');
    }
    if (sessBody && seRes && seRes.ok && seRes.data) {
      const list = seRes.data.sessions || [];
      sessBody.innerHTML = list.length ? list.map((s) => `
        <tr>
          <td class="px-3 py-2">${escTxt((s.loginTime || '—').replace('T', ' ').slice(0, 19))}</td>
          <td class="px-3 py-2">${escTxt(s.logoutTime ? s.logoutTime.replace('T', ' ').slice(0, 19) : '—')}</td>
          <td class="px-3 py-2">${escTxt(s.status)}</td>
          <td class="px-3 py-2">${escTxt(s.durationSeconds)}s</td>
          <td class="px-3 py-2 font-mono">${escTxt(s.ip || '—')}</td>
          <td class="px-3 py-2">${escTxt((s.browser || '') + ' / ' + (s.device || ''))}</td>
          <td class="px-3 py-2 text-right">${s.active ? `<button class="text-[#B42318] hover:underline" data-revoke-sess="${escTxt(s.id)}">Revoke</button>` : '—'}</td>
        </tr>`).join('') : '<tr><td colspan="7" class="px-3 py-4 text-center text-tertiary">No sessions recorded.</td></tr>';
      sessBody.querySelectorAll('[data-revoke-sess]').forEach((b) => {
        b.addEventListener('click', async () => {
          const r = await window.NidsApi.revokeSession(b.dataset.revokeSess);
          showToast(r && r.ok ? 'Session revoked.' : ((r && r.error) || 'Revoke failed.'));
          openAnalystDetail(userId);
        });
      });
    }
    if (actBody && acRes && acRes.ok && acRes.data) {
      const items = Array.isArray(acRes.data) ? acRes.data : (acRes.data.data || []);
      actBody.innerHTML = items.length ? items.map((a) => `
        <tr>
          <td class="px-3 py-2">${escTxt((a.created_at || '—').replace('T', ' ').slice(0, 19))}</td>
          <td class="px-3 py-2">${escTxt(a.activity_type)}</td>
          <td class="px-3 py-2">${escTxt(a.description)}</td>
          <td class="px-3 py-2">${escTxt((a.previous_status || '—') + ' → ' + (a.new_status || '—'))}</td>
          <td class="px-3 py-2">${escTxt(a.duration_seconds || 0)}s</td>
        </tr>`).join('') : '<tr><td colspan="5" class="px-3 py-4 text-center text-tertiary">No activity recorded yet.</td></tr>';
    }
  }

  /* ── Export & Verify buttons ────────────────────────────────────── */
  document.getElementById('btn-verify-audit')?.addEventListener('click', async () => {
    const res = await window.NidsApi.verifyAuditLogs();
    if (res && res.ok && res.data) {
      const d = res.data;
      showToast(d.valid
        ? ('Audit hash chain verified: ' + d.recordsChecked + ' record(s) intact.')
        : ('Audit integrity failure at ' + d.firstBrokenId + ' (seq ' + d.firstBrokenSeq + ')!'));
    } else {
      showToast((res && res.error) || 'Verification failed.');
    }
  });
  document.getElementById('btn-export-audit')?.addEventListener('click', async () => {
    const res = await window.NidsApi.downloadExportCsv('audit-logs');
    showToast(res && res.ok ? 'Audit log CSV exported.' : ((res && res.error) || 'Export failed.'));
  });
  document.getElementById('btn-export-users')?.addEventListener('click', async () => {
    const res = await window.NidsApi.downloadExportCsv('users');
    showToast(res && res.ok ? 'User roster CSV exported.' : ((res && res.error) || 'Export failed.'));
  });

  /* ── Initial load ───────────────────────────────────────────────── */
  loadUsers();
  loadAuditLog();
});
