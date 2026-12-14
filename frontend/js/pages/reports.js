/**
 * Reports & Compliance page — wired to NidsApi.
 * All numbers labelled "Sample data". Download gated by canDownloadReports().
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  /* ── Modal helpers ──────────────────────────────────────────────── */
  const genModal     = document.getElementById('generateReportModal');
  const openGenBtn   = document.getElementById('openGenerateModal');
  const closeGenBtn  = document.getElementById('closeGenerateModal');
  const cancelGenBtn = document.getElementById('cancelGenerateBtn');
  const confirmGenBtn = document.getElementById('confirmGenerateBtn');

  function openModal()  { if (genModal) { genModal.classList.remove('hidden'); genModal.classList.add('flex'); } }
  function closeModal() { if (genModal) { genModal.classList.add('hidden');    genModal.classList.remove('flex'); } }

  if (openGenBtn)   openGenBtn.addEventListener('click', openModal);
  if (closeGenBtn)  closeGenBtn.addEventListener('click', closeModal);
  if (cancelGenBtn) cancelGenBtn.addEventListener('click', closeModal);
  if (genModal)     genModal.addEventListener('click', (e) => { if (e.target === genModal) closeModal(); });

  /* ── Generate report ────────────────────────────────────────────── */
  if (confirmGenBtn) {
    confirmGenBtn.addEventListener('click', async () => {
      confirmGenBtn.disabled = true;
      confirmGenBtn.classList.add('opacity-80', 'pointer-events-none');
      confirmGenBtn.textContent = 'Generating…';

      const typeEl  = document.getElementById('report-type');
      const fmtEl   = document.getElementById('report-format');
      const rangeEl = document.getElementById('report-date-range');
      const params  = {
        type:      typeEl  ? typeEl.value  : 'WEEKLY',
        format:    fmtEl   ? fmtEl.value   : 'PDF',
        dateRange: rangeEl ? rangeEl.value : '7d',
      };

      try {
        const result = await window.NidsApi.generateReport(params);
        if (!result || !result.ok) {
          throw new Error((result && result.error) || 'Report generation failed.');
        }
        const report = result.data || {};
        confirmGenBtn.textContent = 'Generated!';
        if (window.NidsUI) window.NidsUI.showToast('Report "' + (report.title || report.name || params.type) + '" generated.');
        setTimeout(() => {
          closeModal();
          confirmGenBtn.textContent = 'Generate Report';
          confirmGenBtn.disabled = false;
          confirmGenBtn.classList.remove('opacity-80', 'pointer-events-none');
          loadReports(); // refresh table
        }, 900);
      } catch (err) {
        confirmGenBtn.textContent = 'Error — retry';
        confirmGenBtn.disabled = false;
        confirmGenBtn.classList.remove('opacity-80', 'pointer-events-none');
        if (window.NidsUI) window.NidsUI.showToast(err.message || 'Report generation failed.', 'error');
      }
    });
  }

  /* ── Load report list ───────────────────────────────────────────── */
  async function loadReports() {
    if (!window.NidsApi) return;
    try {
      const res = await window.NidsApi.getReports();
      const reports = (res && res.ok && Array.isArray(res.data)) ? res.data : [];
      renderReportsTable(reports);
    } catch (_) { /* keep static HTML fallback */ }
  }

  function renderReportsTable(reports) {
    const tbody = document.getElementById('reports-tbody');
    if (!tbody) return;
    if (!reports.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="px-4 py-8 text-center text-tertiary">No reports generated yet. Use “Generate Report” to create one.</td></tr>';
      return;
    }

    const canDl = window.NidsAuth && window.NidsAuth.canDownloadReports
      ? window.NidsAuth.canDownloadReports()
      : false;

    tbody.innerHTML = '';
    reports.forEach((r) => {
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-surface-container-low transition-colors bg-surface-container-lowest';

      const dlBtn = canDl
        ? `<button class="p-1 hover:bg-surface-container rounded text-primary hover:text-on-primary-container"
              title="Download Document" type="button" data-report-id="${r.id}" data-report-fmt="${r.format || 'PDF'}">
            <svg style="width:16px;height:16px" class="nids-icon" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
              aria-hidden="true"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/>
              <polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
           </button>`
        : `<span class="text-xs text-tertiary" title="Download restricted">—</span>`;

      tr.innerHTML = `
        <td class="px-4 py-2.5 font-medium text-on-surface">${escTxt(r.title || r.name)}</td>
        <td class="px-3 py-2.5">
          <span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-surface-container text-on-surface-variant font-label-sm text-label-sm">
            ${escTxt(r.type || 'REPORT')}
          </span>
        </td>
        <td class="px-3 py-2.5 text-[13px] text-tertiary whitespace-nowrap">${escTxt((r.createdAt || '—').replace('T', ' ').slice(0, 19))}</td>
        <td class="px-3 py-2.5">
          <span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-surface-container-high text-primary text-[12px] font-semibold">
            ${escTxt(r.format || 'PDF')}
          </span>
        </td>
        <td class="px-3 py-2.5 text-[13px] text-right text-tertiary whitespace-nowrap">${escTxt(r.size || '—')}</td>
        <td class="px-4 py-2.5 text-on-surface-variant text-[13px]">${escTxt(r.range || r.scope || '—')}</td>
        <td class="px-3 py-2.5 text-tertiary" id="report-author-${escTxt(r.id)}">${escTxt(r.createdBy || '—')}</td>
        <td class="px-4 py-2.5 text-right">
          <div class="inline-flex items-center gap-1.5">${dlBtn}</div>
        </td>`;
      tbody.appendChild(tr);
    });

    // Bind download buttons
    tbody.querySelectorAll('[data-report-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const rid = btn.dataset.reportId;
        const fmt = btn.dataset.reportFmt || 'PDF';
        try {
          const res = await window.NidsApi.downloadReport(rid, fmt);
          if (!res || !res.ok) throw new Error((res && res.error) || 'Download failed.');
          if (window.NidsUI) window.NidsUI.showToast('Download started.');
        } catch (err) {
          if (window.NidsUI) window.NidsUI.showToast(err.message || 'Download failed.', 'error');
        }
      });
    });
  }

  function escTxt(v) {
    if (v == null) return '';
    return String(v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  loadReports();

  /* ── Restricted Data Access & Streaming CSV Exports ───────────────────── */
  const isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());
  const exportBar = document.getElementById('admin-csv-export-bar');
  const darForm = document.getElementById('dar-request-form');
  const darSelect = document.getElementById('dar-resource-select');
  const darTbody = document.getElementById('dar-requests-tbody');

  if (isAdmin && exportBar) {
    exportBar.classList.remove('hidden');
    exportBar.querySelectorAll('[data-csv-export]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const res = await window.NidsApi.downloadExportCsv(btn.dataset.csvExport);
        if (window.NidsUI) {
          window.NidsUI.showToast(res && res.ok ? ('Exported ' + btn.dataset.csvExport + '.csv') : ((res && res.error) || 'Export failed.'), res && res.ok ? 'success' : 'error');
        }
      });
    });
  }

  async function loadDataAccess() {
    if (!darTbody || !window.NidsApi || typeof window.NidsApi.getDataAccessRequests !== 'function') return;
    const [resR, reqR] = await Promise.all([
      window.NidsApi.getDataAccessResources(),
      window.NidsApi.getDataAccessRequests(),
    ]);
    if (!isAdmin && darForm && resR && resR.ok && Array.isArray(resR.data)) {
      darForm.classList.remove('hidden');
      if (darSelect) {
        darSelect.innerHTML = resR.data.map((r) => `<option value="${escTxt(r.id)}">${escTxt(r.resource_code + ' - ' + r.name)}</option>`).join('');
      }
    }
    const reqs = (reqR && reqR.ok && Array.isArray(reqR.data)) ? reqR.data : [];
    if (!reqs.length) {
      darTbody.innerHTML = '<tr><td colspan="6" class="px-3 py-6 text-center text-tertiary">No data access requests found.</td></tr>';
      return;
    }
    darTbody.innerHTML = reqs.map((d) => `
      <tr>
        <td class="px-3 py-2 font-mono">${escTxt(d.id)}</td>
        <td class="px-3 py-2">${escTxt(d.analyst_name || d.analyst_username)}</td>
        <td class="px-3 py-2">${escTxt(d.resource_name || d.resource_code)}</td>
        <td class="px-3 py-2">${escTxt(d.status)}</td>
        <td class="px-3 py-2 text-[12px] text-tertiary">${d.expires_at ? escTxt(new Date(d.expires_at).toLocaleString()) : '—'}</td>
        <td class="px-3 py-2 text-right">
          <div class="inline-flex items-center gap-1.5">
            ${isAdmin && d.status === 'PENDING' ? `<button class="px-2 py-1 text-xs rounded bg-[#ECFDF5] text-[#065F46]" data-dar-approve="${escTxt(d.id)}">Approve</button><button class="px-2 py-1 text-xs rounded bg-[#FEF3F2] text-[#B42318]" data-dar-reject="${escTxt(d.id)}">Reject</button>` : ''}
            ${isAdmin && d.status === 'APPROVED' ? `<button class="px-2 py-1 text-xs rounded bg-[#FEF3F2] text-[#B42318]" data-dar-revoke="${escTxt(d.id)}">Revoke</button>` : ''}
          </div>
        </td>
      </tr>`).join('');

    darTbody.querySelectorAll('[data-dar-approve]').forEach((b) => {
      b.addEventListener('click', async () => {
        const r = await window.NidsApi.approveDataAccessRequest(b.dataset.darApprove, {});
        if (window.NidsUI) window.NidsUI.showToast(r && r.ok ? 'Access approved.' : ((r && r.error) || 'Failed.'), r && r.ok ? 'success' : 'error');
        loadDataAccess();
      });
    });
    darTbody.querySelectorAll('[data-dar-reject]').forEach((b) => {
      b.addEventListener('click', async () => {
        const reason = window.prompt('Rejection reason:');
        if (!reason) return;
        const r = await window.NidsApi.rejectDataAccessRequest(b.dataset.darReject, { reason });
        if (window.NidsUI) window.NidsUI.showToast(r && r.ok ? 'Access rejected.' : ((r && r.error) || 'Failed.'), r && r.ok ? 'success' : 'error');
        loadDataAccess();
      });
    });
    darTbody.querySelectorAll('[data-dar-revoke]').forEach((b) => {
      b.addEventListener('click', async () => {
        const reason = window.prompt('Revocation reason:', 'Investigation closed');
        if (!reason) return;
        const r = await window.NidsApi.revokeDataAccessRequest(b.dataset.darRevoke, { reason });
        if (window.NidsUI) window.NidsUI.showToast(r && r.ok ? 'Access revoked.' : ((r && r.error) || 'Failed.'), r && r.ok ? 'success' : 'error');
        loadDataAccess();
      });
    });
  }

  if (darForm) {
    darForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const resourceId = darSelect?.value;
      const requestedDurationHours = Number(document.getElementById('dar-duration')?.value || 4);
      const reason = document.getElementById('dar-reason')?.value.trim() || '';
      const r = await window.NidsApi.createDataAccessRequest({ resourceId, requestedDurationHours, reason });
      if (window.NidsUI) window.NidsUI.showToast(r && r.ok ? 'Access request submitted.' : ((r && r.error) || 'Request failed.'), r && r.ok ? 'success' : 'error');
      if (r && r.ok) { darForm.reset(); loadDataAccess(); }
    });
  }

  loadDataAccess();
});
