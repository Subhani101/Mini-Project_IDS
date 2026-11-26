document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAdmin()) return;

  let currentTargetUser = 'analyst3';

  const usersTabBtn = document.getElementById('nav-tab-users');
  const auditTabBtn = document.getElementById('nav-tab-audit');
  const usersContent = document.getElementById('tab-users-content');
  const auditContent = document.getElementById('tab-audit-content');

  function showToast(message) {
    if (window.NidsUI) {
      window.NidsUI.showToast(message);
    }
  }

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

  function openDrawer() {
    switchMainTab('users');
    const drawer = document.getElementById('drawer-add-user');
    if (drawer) drawer.classList.remove('hidden');
  }

  function closeDrawer() {
    const drawer = document.getElementById('drawer-add-user');
    if (drawer) drawer.classList.add('hidden');
  }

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

  function filterUserTable() {
    const search = document.getElementById('user-search-input');
    const query = search ? search.value.toLowerCase() : '';
    const rows = document.querySelectorAll('#user-rows-body tr');
    let visibleCount = 0;

    rows.forEach((row) => {
      const text = row.innerText.toLowerCase();
      const show = text.includes(query);
      row.style.display = show ? '' : 'none';
      if (show) visibleCount += 1;
    });

    const emptyState = document.getElementById('users-empty-state');
    const usersTable = document.getElementById('users-table');
    const tableCard = usersTable ? usersTable.parentElement.parentElement : null;
    if (emptyState && tableCard) {
      emptyState.classList.toggle('hidden', visibleCount !== 0);
      tableCard.classList.toggle('hidden', visibleCount === 0);
    }
  }

  function resetUserFilter() {
    const search = document.getElementById('user-search-input');
    if (search) search.value = '';
    filterUserTable();
  }

  document.querySelectorAll('[data-admin-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.adminTab));
  });

  document.querySelectorAll('[data-open-drawer]').forEach((btn) => {
    btn.addEventListener('click', openDrawer);
  });

  document.querySelectorAll('[data-close-drawer]').forEach((el) => {
    el.addEventListener('click', closeDrawer);
  });

  // Close drawer or modal on Escape
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeDrawer();
      closeDisableModal();
    }
  });

  const userSearchInput = document.getElementById('user-search-input');
  if (userSearchInput) {
    userSearchInput.addEventListener('keyup', filterUserTable);
  }

  const btnResetUserFilter = document.getElementById('btn-reset-user-filter');
  if (btnResetUserFilter) {
    btnResetUserFilter.addEventListener('click', resetUserFilter);
  }

  document.querySelectorAll('[data-user-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const action = btn.dataset.userAction;
      const username = btn.dataset.username || '';
      if (action === 'edit') {
        showToast('Editing user ' + username);
      } else if (action === 'reset') {
        showToast('Password reset requested for ' + username);
      } else if (action === 'disable') {
        promptDisableUser(username);
      } else if (action === 'enable') {
        showToast('User ' + username + ' re-enabled.');
      }
    });
  });

  document.querySelectorAll('[data-close-disable-modal]').forEach((el) => {
    el.addEventListener('click', closeDisableModal);
  });

  const btnConfirmDisable = document.getElementById('btn-confirm-disable');
  if (btnConfirmDisable) {
    btnConfirmDisable.addEventListener('click', () => {
      closeDisableModal();
      showToast('User ' + currentTargetUser + ' disabled.');
    });
  }

  const addUserForm = document.getElementById('add-user-form');
  if (addUserForm) {
    addUserForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const username = document.getElementById('form-username')?.value || 'user';
      closeDrawer();
      showToast('Account ' + username + ' created (prototype).');
    });
  }

  const btnTogglePwd = document.getElementById('btn-toggle-form-pwd');
  if (btnTogglePwd) {
    btnTogglePwd.addEventListener('click', () => {
      const pwdInput = document.getElementById('form-password');
      if (!pwdInput) return;
      pwdInput.type = pwdInput.type === 'password' ? 'text' : 'password';
    });
  }

  const auditFilterAction = document.getElementById('audit-filter-action');
  const auditFilterUser = document.getElementById('audit-filter-user');
  function applyAuditFilters() {
    const action = auditFilterAction ? auditFilterAction.value : 'ALL';
    const user = auditFilterUser ? auditFilterUser.value : 'ALL';
    showToast('Filtered audit log: ' + action + ' / ' + user);
  }
  if (auditFilterAction) auditFilterAction.addEventListener('change', applyAuditFilters);
  if (auditFilterUser) auditFilterUser.addEventListener('change', applyAuditFilters);

  const btnExportAudit = document.getElementById('btn-export-audit');
  if (btnExportAudit) {
    btnExportAudit.addEventListener('click', () => {
      showToast('Audit log CSV exported.');
    });
  }

  const btnExportUsers = document.getElementById('btn-export-users');
  if (btnExportUsers) {
    btnExportUsers.addEventListener('click', () => {
      showToast('User list CSV exported.');
    });
  }

  // Load users & audit log from data-service
  window.NidsData.getUsers();
  window.NidsData.getAudit();
});
