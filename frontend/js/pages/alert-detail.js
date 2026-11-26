document.addEventListener('DOMContentLoaded', () => {
  const mainView = document.getElementById('view-main');
  const loadingView = document.getElementById('view-loading');
  const notfoundView = document.getElementById('view-notfound');

  const btnDefault = document.getElementById('btn-state-default');
  const btnLoading = document.getElementById('btn-state-loading');
  const btnNotfound = document.getElementById('btn-state-notfound');
  const btnSaved = document.getElementById('btn-state-saved');

  const statusPill = document.getElementById('status-pill');
  const statusDot = document.getElementById('status-dot');
  const statusText = document.getElementById('status-text');
  const noteArea = document.getElementById('analyst-note');
  const auditList = document.getElementById('audit-history-list');
  const banner = document.getElementById('inline-alert-banner');
  const inlineSaved = document.getElementById('saved-inline-feedback');

  function applySavedStateUI() {
    if (!statusPill || !statusDot || !statusText || !noteArea || !banner || !inlineSaved) return;
    statusPill.className =
      'flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] bg-[#ECFDF3] border border-[#A6F4C5] text-body-sm font-body-sm text-[#027A48]';
    statusDot.className = 'w-2 h-2 rounded-full bg-[#12B76A]';
    statusText.innerText = 'Confirmed Attack (DoS)';
    noteArea.value =
      'SYN flood signature verified against Gateway router eth0 queue drop logs. Confirmed malicious origin from external host 10.20.4.17. Null-route requested.';

    banner.classList.remove('hidden');
    inlineSaved.classList.remove('hidden');

    if (auditList && !document.getElementById('audit-saved-entry')) {
      const entry = document.createElement('div');
      entry.id = 'audit-saved-entry';
      entry.className = 'flex items-center justify-between text-[#101828]';
      const timeSpan = document.createElement('span');
      timeSpan.className = 'font-code-sm text-code-sm font-semibold';
      timeSpan.textContent = '11:45:10';
      const descSpan = document.createElement('span');
      descSpan.textContent = 'Reviewed by Sarah Jenkins (Analyst): Confirmed Attack';
      entry.appendChild(timeSpan);
      entry.appendChild(descSpan);
      auditList.appendChild(entry);
    }
  }

  function resetSavedStateUI(clearNote = true) {
    if (!statusPill || !statusDot || !statusText || !banner || !inlineSaved) return;
    statusPill.className =
      'flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] bg-[#F2F4F7] border border-[#E4E7EC] text-body-sm font-body-sm text-[#475467]';
    statusDot.className = 'w-2 h-2 rounded-full bg-[#98A2B3]';
    statusText.innerText = 'Unreviewed';
    banner.classList.add('hidden');
    inlineSaved.classList.add('hidden');

    if (clearNote && noteArea) {
      noteArea.value = '';
    }
    const savedEntry = document.getElementById('audit-saved-entry');
    if (savedEntry) {
      savedEntry.remove();
    }
  }

  function switchState(stateName) {
    [btnDefault, btnLoading, btnNotfound, btnSaved].forEach((btn) => {
      if (btn) {
        btn.className =
          'px-2.5 py-1 text-[11px] font-label-sm font-semibold rounded-[3px] text-[#475467] hover:text-[#101828] transition-colors';
      }
    });

    const activeClasses =
      'px-2.5 py-1 text-[11px] font-label-sm font-semibold rounded-[3px] bg-white text-[#101828] shadow-[0_1px_2px_rgba(16,24,40,0.05)] border border-[#D9DEE5]';

    if (mainView) mainView.classList.add('hidden');
    if (loadingView) loadingView.classList.add('hidden');
    if (notfoundView) notfoundView.classList.add('hidden');

    if (stateName === 'default') {
      if (mainView) mainView.classList.remove('hidden');
      if (btnDefault) btnDefault.className = activeClasses;
      resetSavedStateUI(false);
    } else if (stateName === 'loading') {
      if (loadingView) loadingView.classList.remove('hidden');
      if (btnLoading) btnLoading.className = activeClasses;
    } else if (stateName === 'notfound') {
      if (notfoundView) notfoundView.classList.remove('hidden');
      if (btnNotfound) btnNotfound.className = activeClasses;
    } else if (stateName === 'saved') {
      if (mainView) mainView.classList.remove('hidden');
      if (btnSaved) btnSaved.className = activeClasses;
      applySavedStateUI();
    }
  }

  function handleFalsePositive() {
    if (!statusPill || !statusDot || !statusText || !noteArea || !banner || !inlineSaved) return;
    statusPill.className =
      'flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] bg-[#F2F4F7] border border-[#CBD5E1] text-body-sm font-body-sm text-[#475467]';
    statusDot.className = 'w-2 h-2 rounded-full bg-[#64748B]';
    statusText.innerText = 'False Positive (Suppressed)';
    noteArea.value = 'Benign performance load benchmark acknowledged on border interface.';
    banner.classList.remove('hidden');
    inlineSaved.classList.remove('hidden');
  }

  function handleConfirmAttack() {
    if (noteArea && !noteArea.value.trim()) {
      noteArea.value =
        'High confidence DoS flood verified. Escalated to Tier-2 incident response.';
    }
    applySavedStateUI();
  }

  function toggleFeatures() {
    const content = document.getElementById('features-grid-content');
    const btnText = document.getElementById('toggle-features-text');
    const btnIcon = document.getElementById('toggle-features-icon');
    if (!content || !btnText || !btnIcon) return;

    if (content.classList.contains('hidden')) {
      content.classList.remove('hidden');
      btnText.innerText = 'Hide';
      btnIcon.innerText = 'expand_less';
    } else {
      content.classList.add('hidden');
      btnText.innerText = 'Show all (41)';
      btnIcon.innerText = 'expand_more';
    }
  }

  document.querySelectorAll('[data-detail-state]').forEach((btn) => {
    btn.addEventListener('click', () => switchState(btn.dataset.detailState));
  });

  const btnFalsePos = document.getElementById('btn-false-positive');
  const btnConfirm = document.getElementById('btn-confirm-attack');
  const btnSave = document.getElementById('btn-save-review');
  const btnDismissBanner = document.getElementById('btn-dismiss-banner');
  const btnToggleFeatures = document.getElementById('btn-toggle-features');
  const btnNotfoundRetry = document.getElementById('btn-notfound-retry');

  if (btnFalsePos) btnFalsePos.addEventListener('click', handleFalsePositive);
  if (btnConfirm) btnConfirm.addEventListener('click', handleConfirmAttack);
  if (btnSave) btnSave.addEventListener('click', applySavedStateUI);
  if (btnDismissBanner && banner) {
    btnDismissBanner.addEventListener('click', () => banner.classList.add('hidden'));
  }
  if (btnToggleFeatures) btnToggleFeatures.addEventListener('click', toggleFeatures);
  if (btnNotfoundRetry) {
    btnNotfoundRetry.addEventListener('click', () => switchState('default'));
  }
});
