/**
 * Incident Response & Playbooks page interactions.
 * Handles directive filtering, modals (quarantine & custom rule), and rule actions.
 */
(function initIncidentResponse() {
  const searchInput = document.getElementById('table-search-input');
  const searchClearBtn = document.getElementById('search-clear-btn');
  const typeFilter = document.getElementById('rule-type-filter');
  const statusFilter = document.getElementById('status-filter');
  const tbody = document.getElementById('directives-tbody');
  const activeCountBadge = document.getElementById('active-count-badge');
  const refreshBtn = document.getElementById('refresh-table-btn');

  const emergencyModal = document.getElementById('emergency-modal');
  const openEmergencyBtn = document.getElementById('open-emergency-modal');
  const ruleModal = document.getElementById('rule-modal');
  const openRuleBtn = document.getElementById('open-rule-modal');

  if (!tbody) return;

  let directivesCache = [];

  function isAdminNow() {
    return !!(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());
  }

  function ruleStatusMeta(status) {
    const s = String(status || 'Active');
    if (s === 'Active') {
      return { attr: 'Active', label: 'Enforcing', cls: 'bg-surface-container-high text-primary border-outline-variant' };
    }
    if (s === 'Paused') {
      return { attr: 'Paused', label: 'Paused', cls: 'bg-[#FFFAEB] text-[#B54708] border-[#FEDF89]' };
    }
    return { attr: s, label: s, cls: 'bg-surface-container text-on-surface-variant border-outline-variant' };
  }

  function ruleActionLabel(action) {
    switch (String(action || 'BLOCK').toUpperCase()) {
      case 'BLOCK': return 'DROP INGRESS';
      case 'ALERT': return 'ALERT ONLY';
      case 'ALLOW': return 'ALLOW';
      case 'MONITOR': return 'MONITOR';
      default: return String(action || 'BLOCK');
    }
  }

  async function loadDirectives() {
    if (!tbody || !window.NidsApi || typeof window.NidsApi.getRules !== 'function') return;
    const res = await window.NidsApi.getRules();
    if (!res || !res.ok) {
      tbody.innerHTML = '<tr><td colspan="9" class="px-3 py-6 text-center text-error">' +
        escInc((res && res.error) || 'Failed to load containment directives.') + '</td></tr>';
      filterTable();
      return;
    }
    directivesCache = Array.isArray(res.data) ? res.data : [];
    if (!directivesCache.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="px-3 py-6 text-center text-tertiary">No containment directives yet. Create one with “New Rule” or use Emergency Quarantine.</td></tr>';
      filterTable();
      return;
    }

    const admin = isAdminNow();
    tbody.innerHTML = directivesCache.map((r) => {
      const st = ruleStatusMeta(r.status);
      const actionLabel = ruleActionLabel(r.action);
      const adminBtns = admin
        ? (st.attr !== 'Active'
            ? '<button type="button" class="h-6 px-2 rounded-[3px] border border-primary-container text-on-primary bg-primary font-label-sm text-label-sm font-medium transition-colors" data-directive-approve="' + escInc(r.id) + '">Approve</button>'
            : '') +
          '<button type="button" class="h-6 px-2 rounded-[3px] border border-error/30 text-error bg-error-container hover:bg-error/20 font-label-sm text-label-sm font-medium transition-colors" data-directive-revoke="' + escInc(r.id) + '">Revoke</button>'
        : '<span class="text-[11px] text-tertiary">Admin only</span>';
      return `
        <tr class="hover:bg-surface-container-low/70 transition-colors" data-ip="${escInc(r.pattern)}" data-rule="${escInc(r.id)}" data-status="${escInc(st.attr)}" data-type="${escInc(String(r.action || 'BLOCK').toUpperCase())}">
          <td class="px-3.5 py-2 font-code-table text-code-table font-semibold text-primary">${escInc(r.id)}</td>
          <td class="px-3 py-2 font-code-table text-code-table">
            <span class="px-1.5 py-0.5 rounded-[3px] bg-surface-container-high text-on-surface font-semibold">${escInc(r.pattern)}</span>
          </td>
          <td class="px-3 py-2">
            <div class="flex items-center gap-1.5">
              <span class="w-1.5 h-1.5 rounded-full bg-primary"></span>
              <span class="font-medium text-on-surface">${escInc(r.name)}</span>
            </div>
          </td>
          <td class="px-3 py-2 font-code-sm text-code-sm text-on-surface">
            <span class="text-primary font-semibold">${escInc(actionLabel)}</span>
          </td>
          <td class="px-3 py-2 font-body-sm text-body-sm">
            <span class="px-1.5 py-0.5 rounded-[3px] bg-surface-container text-[12px] text-on-surface-variant">NIDS Rules Engine</span>
          </td>
          <td class="px-3 py-2 font-code-sm text-code-sm text-on-surface-variant">
            <span class="text-on-surface font-medium">Manual</span>
          </td>
          <td class="px-3 py-2 text-center">
            <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] font-label-sm text-label-sm font-semibold border ${st.cls}">
              <span class="w-1.5 h-1.5 rounded-full bg-current"></span>
              ${escInc(st.label)}
            </span>
          </td>
          <td class="px-3 py-2 text-[13px] text-on-surface-variant whitespace-nowrap">${escInc(r.createdBy || '—')}</td>
          <td class="px-3.5 py-2 text-right">
            <div class="inline-flex items-center gap-1">
              <button type="button" class="h-6 px-2 rounded-[3px] border border-outline-variant bg-surface-container-lowest text-on-surface hover:bg-surface-container-low font-label-sm text-label-sm font-medium transition-colors" data-directive-inspect="${escInc(r.id)}">Inspect</button>
              ${adminBtns}
            </div>
          </td>
        </tr>`;
    }).join('');

    tbody.querySelectorAll('[data-directive-inspect]').forEach((b) => {
      b.addEventListener('click', () => {
        const rule = directivesCache.find((x) => String(x.id) === String(b.dataset.directiveInspect));
        if (!rule) return;
        showToast(rule.id + ' · ' + (rule.name || 'Directive') + ' · ' + rule.pattern + ' · ' + (rule.action || 'BLOCK') + ' · created ' + (rule.createdAt || '—'), 'primary');
      });
    });
    tbody.querySelectorAll('[data-directive-approve]').forEach((b) => {
      b.addEventListener('click', async () => {
        const res2 = await window.NidsApi.updateRule(b.dataset.directiveApprove, { status: 'Active' });
        showToast(res2 && res2.ok ? 'Directive approved and enforcing.' : ((res2 && res2.error) || 'Approve failed.'), res2 && res2.ok ? 'primary' : 'error');
        loadDirectives();
      });
    });
    tbody.querySelectorAll('[data-directive-revoke]').forEach((b) => {
      b.addEventListener('click', () => window.revokeRule(b.dataset.directiveRevoke));
    });

    filterTable();
  }

  function filterTable() {
    const query = (searchInput ? searchInput.value : '').trim().toLowerCase();
    const selectedType = typeFilter ? typeFilter.value : 'ALL';
    const selectedStatus = statusFilter ? statusFilter.value : 'ALL';

    if (searchClearBtn) {
      searchClearBtn.classList.toggle('hidden', query.length === 0);
    }

    const rows = tbody.querySelectorAll('tr');
    let visibleCount = 0;

    rows.forEach((row) => {
      const ruleId = (row.getAttribute('data-rule') || '').toLowerCase();
      const ip = (row.getAttribute('data-ip') || '').toLowerCase();
      const type = row.getAttribute('data-type') || '';
      const status = row.getAttribute('data-status') || '';
      const textContent = row.innerText.toLowerCase();

      const matchesSearch = !query || ruleId.includes(query) || ip.includes(query) || textContent.includes(query);
      const matchesType = selectedType === 'ALL' || type === selectedType;
      const matchesStatus = selectedStatus === 'ALL' || status === selectedStatus;

      if (matchesSearch && matchesType && matchesStatus) {
        row.style.display = '';
        visibleCount++;
      } else {
        row.style.display = 'none';
      }
    });

    if (activeCountBadge) {
      activeCountBadge.innerText = `${visibleCount} Rules Displayed`;
    }
  }

  if (searchInput) searchInput.addEventListener('input', filterTable);
  if (typeFilter) typeFilter.addEventListener('change', filterTable);
  if (statusFilter) statusFilter.addEventListener('change', filterTable);

  if (searchClearBtn) {
    searchClearBtn.addEventListener('click', () => {
      searchInput.value = '';
      filterTable();
      searchInput.focus();
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', async () => {
      refreshBtn.classList.add('animate-spin');
      await loadDirectives();
      refreshBtn.classList.remove('animate-spin');
      showToast('Containment directives refreshed from backend.', 'primary');
    });
  }

  if (openEmergencyBtn && emergencyModal) {
    openEmergencyBtn.addEventListener('click', () => {
      emergencyModal.classList.remove('hidden');
    });
  }

  if (openRuleBtn && ruleModal) {
    openRuleBtn.addEventListener('click', () => {
      ruleModal.classList.remove('hidden');
    });
  }

  document.querySelectorAll('.close-emergency-modal').forEach((btn) => {
    btn.addEventListener('click', () => emergencyModal && emergencyModal.classList.add('hidden'));
  });

  document.querySelectorAll('.close-rule-modal').forEach((btn) => {
    btn.addEventListener('click', () => ruleModal && ruleModal.classList.add('hidden'));
  });

  const confirmQuarantineBtn = document.getElementById('confirm-quarantine-btn');
  if (confirmQuarantineBtn) {
    confirmQuarantineBtn.addEventListener('click', async () => {
      const target = document.getElementById('quarantine-target').value.trim();
      const ack = document.getElementById('quarantine-ack').checked;
      if (!target) {
        showToast('Please specify a target CIDR or Host IP.', 'error');
        return;
      }
      if (!ack) {
        showToast('Confirmation checkbox is required.', 'error');
        return;
      }
      if (!window.NidsApi || typeof window.NidsApi.createRule !== 'function') {
        showToast('Backend is not available.', 'error');
        return;
      }
      const r = await window.NidsApi.createRule({
        name: 'Emergency quarantine',
        pattern: target,
        action: 'BLOCK',
      });
      if (!r || !r.ok) {
        showToast((r && r.error) || 'Emergency quarantine failed.', 'error');
        return;
      }
      if (emergencyModal) emergencyModal.classList.add('hidden');
      showToast(`Emergency quarantine deployed for ${target}.`, 'error');
      loadDirectives();
    });
  }

  const confirmCreateRuleBtn = document.getElementById('confirm-create-rule-btn');
  if (confirmCreateRuleBtn) {
    confirmCreateRuleBtn.addEventListener('click', async () => {
      const ip = document.getElementById('new-rule-ip').value.trim();
      const vector = document.getElementById('new-rule-vector').value.trim();

      if (!ip) {
        showToast('Please specify a valid Target IP.', 'error');
        return;
      }
      if (!window.NidsApi || typeof window.NidsApi.createRule !== 'function') {
        showToast('Backend is not available.', 'error');
        return;
      }

      const r = await window.NidsApi.createRule({
        name: vector || 'Manual containment directive',
        pattern: ip,
        action: 'BLOCK',
      });
      if (!r || !r.ok) {
        showToast((r && r.error) || 'Directive creation failed.', 'error');
        return;
      }

      if (ruleModal) ruleModal.classList.add('hidden');
      showToast(`Directive ${r.data && r.data.id ? r.data.id : ''} created and enforced.`, 'primary');
      loadDirectives();
    });
  }

  window.revokeRule = async function (ruleId) {
    if (!confirm(`Revoke directive ${ruleId} and remove it from the active containment policy?`)) return;
    if (!window.NidsApi || typeof window.NidsApi.deleteRule !== 'function') {
      showToast('Backend is not available.', 'error');
      return;
    }
    const r = await window.NidsApi.deleteRule(ruleId);
    showToast(r && r.ok ? `Rule ${ruleId} revoked.` : ((r && r.error) || 'Revoke failed.'), r && r.ok ? 'primary' : 'error');
    loadDirectives();
  };

  window.extendRule = function (ruleId) {
    showToast(`Rule ${ruleId} is a manual directive with no automatic expiry to extend.`, 'primary');
  };

  window.approveRule = async function (ruleId) {
    if (!window.NidsApi || typeof window.NidsApi.updateRule !== 'function') {
      showToast('Backend is not available.', 'error');
      return;
    }
    const r = await window.NidsApi.updateRule(ruleId, { status: 'Active' });
    showToast(r && r.ok ? `Directive ${ruleId} approved and enforcing.` : ((r && r.error) || 'Approve failed.'), r && r.ok ? 'primary' : 'error');
    loadDirectives();
  };

  window.inspectRule = function (ruleId) {
    const rule = directivesCache.find((x) => String(x.id) === String(ruleId));
    if (!rule) {
      showToast(`Inspector pinned to ${ruleId}.`, 'primary');
      return;
    }
    showToast(`${rule.id} · ${rule.name} · ${rule.pattern} · ${rule.action} · ${rule.status}`, 'primary');
  };

  window.copyHexDump = function () {
    showToast('Bytecode disassembly copied to clipboard.', 'primary');
  };

  function showToast(message, type) {
    const toastContainer = document.getElementById('toast-container');
    if (!toastContainer) return;
    const toast = document.createElement('div');
    toast.className = `pointer-events-auto flex items-center gap-2 px-3 py-2 rounded-[4px] shadow-md border font-body-sm text-body-sm transition-all duration-200 transform translate-y-2 opacity-0 ${
      type === 'error'
        ? 'bg-error-container text-on-error-container border-error/30'
        : 'bg-surface-container-lowest text-on-surface border-outline-variant'
    }`;

    toast.innerHTML = `
      ${window.NidsUI ? window.NidsUI.icon(type === "error" ? "error" : "check_circle", "16px") : ""}
      <span>${message}</span>
    `;

    toastContainer.appendChild(toast);
    requestAnimationFrame(() => {
      toast.classList.remove('translate-y-2', 'opacity-0');
    });

    setTimeout(() => {
      toast.classList.add('opacity-0', 'translate-y-2');
      setTimeout(() => toast.remove(), 250);
    }, 3200);
  }

  /* ── Database-backed Incident Cases & Responses ────────────────────────── */
  const incTbody = document.getElementById('incident-cases-tbody');
  const incForm = document.getElementById('inc-create-form');
  const incAnalystSel = document.getElementById('inc-new-analyst');
  const isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());

  function escInc(v) {
    return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  async function loadIncidentCases() {
    if (!incTbody || !window.NidsApi || typeof window.NidsApi.getIncidentQueue !== 'function') return;
    const res = await window.NidsApi.getIncidentQueue({ page: 1, pageSize: 25 });
    const list = (res && res.ok && res.data) ? (Array.isArray(res.data) ? res.data : (res.data.data || [])) : [];
    if (!list.length) {
      incTbody.innerHTML = '<tr><td colspan="7" class="px-3 py-6 text-center text-tertiary">No incidents assigned or recorded yet.</td></tr>';
      return;
    }
    incTbody.innerHTML = list.map((inc) => {
      const dueStr = inc.dueAt ? new Date(inc.dueAt).toLocaleString() : '—';
      return `
        <tr>
          <td class="px-3 py-2 font-mono font-semibold">${escInc(inc.incidentCode)}</td>
          <td class="px-3 py-2">${escInc(inc.title)}${inc.overdue ? ' <span class="text-[#B42318] text-[11px] font-semibold">(OVERDUE)</span>' : ''}</td>
          <td class="px-3 py-2">${escInc(inc.priority)}</td>
          <td class="px-3 py-2">${escInc(inc.status)}</td>
          <td class="px-3 py-2">${escInc(inc.assignedAnalystName || 'Unassigned')}</td>
          <td class="px-3 py-2 text-[12px] text-tertiary">${escInc(dueStr)}</td>
          <td class="px-3 py-2 text-right">
            <div class="inline-flex items-center gap-1.5">
              ${inc.status === 'ASSIGNED' || inc.status === 'REOPENED' ? `<button class="px-2 py-1 text-xs rounded border border-outline-variant hover:bg-surface-container" data-inc-status="IN_PROGRESS" data-inc-id="${escInc(inc.id)}" data-inc-ver="${inc.version}">Start</button>` : ''}
              ${inc.status !== 'COMPLETED' ? `<button class="px-2 py-1 text-xs rounded border border-outline-variant hover:bg-surface-container" data-inc-status="COMPLETED" data-inc-id="${escInc(inc.id)}" data-inc-ver="${inc.version}">Complete</button>` : ''}
              ${isAdmin && inc.status === 'COMPLETED' ? `<button class="px-2 py-1 text-xs rounded border border-outline-variant text-[#B42318]" data-inc-reopen="${escInc(inc.id)}" data-inc-ver="${inc.version}">Reopen</button>` : ''}
              ${!isAdmin ? `<button class="px-2 py-1 text-xs rounded bg-[#EFF6FF] text-[#1D4ED8]" data-inc-respond="${escInc(inc.id)}">Respond</button>` : ''}
            </div>
          </td>
        </tr>`;
    }).join('');

    incTbody.querySelectorAll('[data-inc-status]').forEach((b) => {
      b.addEventListener('click', async () => {
        const r = await window.NidsApi.updateIncidentStatus(b.dataset.incId, {
          status: b.dataset.incStatus,
          version: Number(b.dataset.incVer),
        });
        showToast(r && r.ok ? ('Status updated to ' + b.dataset.incStatus) : ((r && r.error) || 'Update failed.'), r && r.ok ? 'primary' : 'error');
        loadIncidentCases();
      });
    });
    incTbody.querySelectorAll('[data-inc-reopen]').forEach((b) => {
      b.addEventListener('click', async () => {
        const reason = window.prompt('Reason for reopening incident:');
        if (!reason) return;
        const r = await window.NidsApi.reopenIncident(b.dataset.incReopen, { reason, version: Number(b.dataset.incVer) });
        showToast(r && r.ok ? 'Incident reopened.' : ((r && r.error) || 'Reopen failed.'), r && r.ok ? 'primary' : 'error');
        loadIncidentCases();
      });
    });
    incTbody.querySelectorAll('[data-inc-respond]').forEach((b) => {
      b.addEventListener('click', async () => {
        const body = window.prompt('Enter incident response report:');
        if (!body) return;
        const r = await window.NidsApi.submitIncidentResponse(b.dataset.incRespond, { body });
        showToast(r && r.ok ? 'Response submitted.' : ((r && r.error) || 'Submission failed.'), r && r.ok ? 'primary' : 'error');
        loadIncidentCases();
      });
    });
  }

  if (isAdmin && incForm) {
    incForm.classList.remove('hidden');
    if (incAnalystSel && window.NidsApi && typeof window.NidsApi.getAnalysts === 'function') {
      window.NidsApi.getAnalysts({ page: 1, pageSize: 100, status: 'ACTIVE' }).then((r) => {
        const list = (r && r.ok && r.data) ? (Array.isArray(r.data) ? r.data : (r.data.data || [])) : [];
        list.forEach((a) => {
          const opt = document.createElement('option');
          opt.value = a.id;
          opt.textContent = (a.name || a.username) + ' (' + (a.analystId || a.username) + ')';
          incAnalystSel.appendChild(opt);
        });
      });
    }
    incForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const title = document.getElementById('inc-new-title')?.value.trim();
      const priority = document.getElementById('inc-new-priority')?.value || 'MEDIUM';
      const assignedAnalystId = incAnalystSel?.value || '';
      const dueRaw = document.getElementById('inc-new-due')?.value;
      const dueAt = dueRaw ? new Date(dueRaw).toISOString() : undefined;
      const r = await window.NidsApi.createIncident({ title, priority, assignedAnalystId, dueAt });
      showToast(r && r.ok ? ('Created ' + r.data.incidentCode) : ((r && r.error) || 'Create failed.'), r && r.ok ? 'primary' : 'error');
      if (r && r.ok) {
        incForm.reset();
        loadIncidentCases();
      }
    });
  }

  document.getElementById('btn-refresh-incidents')?.addEventListener('click', loadIncidentCases);
  loadIncidentCases();
  loadDirectives();
})();
