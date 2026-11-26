document.addEventListener('DOMContentLoaded', () => {
  let currentTargetUser = 'analyst3';

  const usersTabBtn = document.getElementById('nav-tab-users');
  const auditTabBtn = document.getElementById('nav-tab-audit');
  const usersContent = document.getElementById('tab-users-content');
  const auditContent = document.getElementById('tab-audit-content');
  const stateBtnUsers = document.getElementById('btn-state-users');
  const stateBtnAudit = document.getElementById('btn-state-audit');

  function showToast(message) {
    if (window.NidsUI) {
      window.NidsUI.showToast(message);
    }
  }

  function switchMainTab(tab) {
    if (!usersContent || !auditContent || !usersTabBtn || !auditTabBtn) return;
    if (tab === 'users') {
      usersContent.classList.remove('hidden');
      auditContent.classList.add('hidden');

      usersTabBtn.className =
        'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2';
      auditTabBtn.className =
        'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';

      if (stateBtnUsers) {
        stateBtnUsers.className =
          'px-2.5 py-1 text-label-sm font-label-sm bg-[#1D4ED8] text-white rounded-[3px] transition-colors';
      }
      if (stateBtnAudit) {
        stateBtnAudit.className =
          'px-2.5 py-1 text-label-sm font-label-sm text-on-surface hover:bg-[#E4E7EC] rounded-[3px] transition-colors';
      }
    } else {
      usersContent.classList.add('hidden');
      auditContent.classList.remove('hidden');

      auditTabBtn.className =
        'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2';
      usersTabBtn.className =
        'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';

      if (stateBtnAudit) {
        stateBtnAudit.className =
          'px-2.5 py-1 text-label-sm font-label-sm bg-[#1D4ED8] text-white rounded-[3px] transition-colors';
      }
      if (stateBtnUsers) {
        stateBtnUsers.className =
          'px-2.5 py-1 text-label-sm font-label-sm text-on-surface hover:bg-[#E4E7EC] rounded-[3px] transition-colors';
      }
    }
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

  function toggleEmptyState() {
    switchMainTab('users');
    const search = document.getElementById('user-search-input');
    if (!search) return;
    if (search.value === 'xyz_nomatch') {
      resetUserFilter();
    } else {
      search.value = 'xyz_nomatch';
      filterUserTable();
    }
  }

  // Main tabs & state switcher
  document.querySelectorAll('[data-admin-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.adminTab));
  });

  document.querySelectorAll('[data-open-drawer]').forEach((btn) => {
    btn.addEventListener('click', openDrawer);
  });

  document.querySelectorAll('[data-close-drawer]').forEach((el) => {
    el.addEventListener('click', closeDrawer);
  });

  const btnStateModal = document.getElementById('btn-state-modal');
  if (btnStateModal) {
    btnStateModal.addEventListener('click', () => promptDisableUser('analyst3'));
  }

  const btnStateEmpty = document.getElementById('btn-state-empty');
  if (btnStateEmpty) {
    btnStateEmpty.addEventListener('click', toggleEmptyState);
  }

  const userSearchInput = document.getElementById('user-search-input');
  if (userSearchInput) {
    userSearchInput.addEventListener('keyup', filterUserTable);
  }

  const btnResetUserFilter = document.getElementById('btn-reset-user-filter');
  if (btnResetUserFilter) {
    btnResetUserFilter.addEventListener('click', resetUserFilter);
  }

  // Row user actions
  document.querySelectorAll('[data-user-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const action = btn.dataset.userAction;
      const username = btn.dataset.username || '';
      if (action === 'edit') {
        showToast('Opening credential inspector for ' + username);
      } else if (action === 'reset') {
        showToast('Temporary password token generated for ' + username);
      } else if (action === 'disable') {
        promptDisableUser(username);
      } else if (action === 'enable') {
        showToast('Principal ' + username + ' re-enabled successfully.');
      }
    });
  });

  // Disable modal controls
  document.querySelectorAll('[data-close-disable-modal]').forEach((el) => {
    el.addEventListener('click', closeDisableModal);
  });

  const btnConfirmDisable = document.getElementById('btn-confirm-disable');
  if (btnConfirmDisable) {
    btnConfirmDisable.addEventListener('click', () => {
      closeDisableModal();
      showToast(
        'Principal ' + currentTargetUser + ' disabled. Revocation event appended to audit log.'
      );
    });
  }

  // Add user drawer form
  const addUserForm = document.getElementById('add-user-form');
  if (addUserForm) {
    addUserForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const username = document.getElementById('form-username')?.value || 'user';
      closeDrawer();
      showToast('Account ' + username + ' created. Activation challenge staged.');
    });
  }

  const btnTogglePwd = document.getElementById('btn-toggle-form-pwd');
  if (btnTogglePwd) {
    btnTogglePwd.addEventListener('click', () => {
      const pwdInput = document.getElementById('form-password');
      const pwdIcon = document.getElementById('pwd-icon');
      if (!pwdInput || !pwdIcon) return;
      if (pwdInput.type === 'password') {
        pwdInput.type = 'text';
        pwdIcon.textContent = 'visibility_off';
      } else {
        pwdInput.type = 'password';
        pwdIcon.textContent = 'visibility';
      }
    });
  }

  // Audit filters & exports
  const auditFilterAction = document.getElementById('audit-filter-action');
  const auditFilterUser = document.getElementById('audit-filter-user');
  function applyAuditFilters() {
    const action = auditFilterAction ? auditFilterAction.value : 'ALL';
    const user = auditFilterUser ? auditFilterUser.value : 'ALL';
    showToast('Applied ledger filter: ' + action + ' / ' + user);
  }
  if (auditFilterAction) auditFilterAction.addEventListener('change', applyAuditFilters);
  if (auditFilterUser) auditFilterUser.addEventListener('change', applyAuditFilters);

  const btnExportAudit = document.getElementById('btn-export-audit');
  if (btnExportAudit) {
    btnExportAudit.addEventListener('click', () => {
      showToast('Audit log CSV exported (SHA256 signature verified).');
    });
  }

  const btnExportUsers = document.getElementById('btn-export-users');
  if (btnExportUsers) {
    btnExportUsers.addEventListener('click', () => {
      showToast('User directory roster exported as crypt-signed CSV.');
    });
  }
});
