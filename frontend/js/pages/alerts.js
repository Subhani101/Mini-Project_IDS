document.addEventListener('DOMContentLoaded', () => {
  const views = ['default', 'skeleton', 'empty', 'error'];
  const stateButtons = document.querySelectorAll('#state-toggles [data-alert-state]');

  function switchState(state) {
    views.forEach((v) => {
      const el = document.getElementById('view-' + v);
      if (el) {
        el.classList.toggle('hidden', v !== state);
      }
    });

    stateButtons.forEach((btn) => {
      const active = btn.dataset.alertState === state;
      btn.className = active
        ? 'px-2.5 py-1 rounded-[4px] text-[11px] font-semibold bg-[#17335A] text-white'
        : 'px-2.5 py-1 rounded-[4px] text-[11px] font-medium bg-[#F2F4F7] text-[#475467] hover:bg-[#E4E7EC]';
    });
  }

  document.querySelectorAll('[data-alert-state]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchState(btn.dataset.alertState);
    });
  });

  // Filter table rows client-side when typing IP or changing dropdowns
  const searchInput = document.getElementById('alerts-search-input');
  const typeSelect = document.getElementById('alerts-filter-type');
  const prioritySelect = document.getElementById('alerts-filter-priority');
  const statusSelect = document.getElementById('alerts-filter-status');
  const clearFiltersBtn = document.getElementById('alerts-clear-filters');
  const tbodyRows = document.querySelectorAll('#view-default tbody tr');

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

    if (visible === 0) {
      switchState('empty');
    } else {
      switchState('default');
    }
  }

  function resetAllFilters() {
    if (searchInput) searchInput.value = '';
    if (typeSelect) typeSelect.value = 'all';
    if (prioritySelect) prioritySelect.value = 'all';
    if (statusSelect) statusSelect.value = 'all';
    tbodyRows.forEach((row) => {
      row.style.display = '';
    });
    switchState('default');
  }

  if (searchInput) searchInput.addEventListener('input', applyAlertFilters);
  if (typeSelect) typeSelect.addEventListener('change', applyAlertFilters);
  if (prioritySelect) prioritySelect.addEventListener('change', applyAlertFilters);
  if (statusSelect) statusSelect.addEventListener('change', applyAlertFilters);
  if (clearFiltersBtn) clearFiltersBtn.addEventListener('click', resetAllFilters);

  document.querySelectorAll('[data-reset-alert-filters]').forEach((btn) => {
    btn.addEventListener('click', resetAllFilters);
  });

  // Navigate to Alert Detail on row click
  tbodyRows.forEach((row) => {
    row.addEventListener('click', () => {
      window.location.href = 'alert-detail.html';
    });
  });
});
