document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  const views = ['default', 'skeleton', 'empty', 'error'];

  function showView(state) {
    views.forEach((v) => {
      const el = document.getElementById('view-' + v);
      if (el) el.classList.toggle('hidden', v !== state);
    });
  }

  const searchInput = document.getElementById('alerts-search-input');
  const typeSelect = document.getElementById('alerts-filter-type');
  const prioritySelect = document.getElementById('alerts-filter-priority');
  const statusSelect = document.getElementById('alerts-filter-status');
  const clearFiltersBtn = document.getElementById('alerts-clear-filters');
  const retryBtn = document.getElementById('btn-retry-alerts');
  const tbodyRows = document.querySelectorAll('#view-default tbody tr');

  function loadAlerts() {
    showView('skeleton');
    window.NidsData.getAlerts()
      .then((alerts) => {
        if (!alerts || alerts.length === 0) {
          showView('empty');
        } else {
          showView('default');
          applyAlertFilters();
        }
      })
      .catch(() => {
        showView('error');
      });
  }

  function applyAlertFilters() {
    if (!tbodyRows.length) return;
    const ipQuery = (searchInput ? searchInput.value : '').trim().toLowerCase();
    const attackFilter = typeSelect ? typeSelect.value : 'all';
    const prioFilter = prioritySelect ? prioritySelect.value : 'all';
    const statusFilter = statusSelect ? statusSelect.value : 'all';

    let visible = 0;
    tbodyRows.forEach((row) => {
      const text = row.innerText.toLowerCase();
      const matchIp = !ipQuery || text.includes(ipQuery);
      const matchType = attackFilter === 'all' || text.includes(attackFilter.toLowerCase());
      const matchPrio = prioFilter === 'all' || text.includes(prioFilter.toLowerCase());
      const matchStatus = statusFilter === 'all' || text.includes(statusFilter.toLowerCase());
      const show = matchIp && matchType && matchPrio && matchStatus;
      row.style.display = show ? '' : 'none';
      if (show) visible += 1;
    });

    showView(visible === 0 ? 'empty' : 'default');
  }

  function resetAllFilters() {
    if (searchInput) searchInput.value = '';
    if (typeSelect) typeSelect.value = 'all';
    if (prioritySelect) prioritySelect.value = 'all';
    if (statusSelect) statusSelect.value = 'all';
    tbodyRows.forEach((row) => {
      row.style.display = '';
    });
    showView('default');
  }

  if (searchInput) searchInput.addEventListener('input', applyAlertFilters);
  if (typeSelect) typeSelect.addEventListener('change', applyAlertFilters);
  if (prioritySelect) prioritySelect.addEventListener('change', applyAlertFilters);
  if (statusSelect) statusSelect.addEventListener('change', applyAlertFilters);
  if (clearFiltersBtn) clearFiltersBtn.addEventListener('click', resetAllFilters);
  if (retryBtn) retryBtn.addEventListener('click', loadAlerts);

  document.querySelectorAll('[data-reset-alert-filters]').forEach((btn) => {
    btn.addEventListener('click', resetAllFilters);
  });

  tbodyRows.forEach((row) => {
    row.addEventListener('click', () => {
      window.location.href = 'alert-detail.html';
    });
  });

  loadAlerts();
});
