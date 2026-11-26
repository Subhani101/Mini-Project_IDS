document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  const mainView = document.getElementById('view-main');
  const loadingView = document.getElementById('view-loading');
  const notfoundView = document.getElementById('view-notfound');

  const statusPill = document.getElementById('status-pill');
  const statusDot = document.getElementById('status-dot');
  const statusText = document.getElementById('status-text');
  const noteArea = document.getElementById('analyst-note');
  const auditList = document.getElementById('audit-history-list');
  const banner = document.getElementById('inline-alert-banner');
  const inlineSaved = document.getElementById('saved-inline-feedback');

  function showView(stateName) {
    if (mainView) mainView.classList.toggle('hidden', stateName !== 'default');
    if (loadingView) loadingView.classList.toggle('hidden', stateName !== 'loading');
    if (notfoundView) notfoundView.classList.toggle('hidden', stateName !== 'notfound');
  }

  const params = new URLSearchParams(window.location.search);
  const alertId = params.get('id') || 'ALT-2048';

  showView('loading');
  window.NidsData.getAlert(alertId)
    .then(() => {
      showView('default');
    })
    .catch(() => {
      showView('notfound');
    });

  function applyReviewUI(decision, labelText, pillBg, dotColor, defaultNote) {
    if (statusPill) {
      statusPill.className =
        'flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] border text-body-sm font-body-sm ' + pillBg;
    }
    if (statusDot) statusDot.className = 'w-2 h-2 rounded-full ' + dotColor;
    if (statusText) statusText.innerText = labelText;
    if (noteArea && !noteArea.value.trim() && defaultNote) {
      noteArea.value = defaultNote;
    }
    if (banner) banner.classList.remove('hidden');
    if (inlineSaved) inlineSaved.classList.remove('hidden');

    if (auditList && !document.getElementById('audit-saved-entry')) {
      const entry = document.createElement('div');
      entry.id = 'audit-saved-entry';
      entry.className = 'flex items-center justify-between text-[#1F2937]';
      const timeSpan = document.createElement('span');
      timeSpan.className = 'font-code-sm text-code-sm font-semibold';
      const now = new Date();
      timeSpan.textContent = now.toTimeString().slice(0, 8);
      const descSpan = document.createElement('span');
      const user = (window.NidsAuth && window.NidsAuth.getUserName()) || 'Sarah Jenkins';
      descSpan.textContent = 'Reviewed by ' + user + ': ' + labelText;
      entry.appendChild(timeSpan);
      entry.appendChild(descSpan);
      auditList.appendChild(entry);
    }

    window.NidsData.reviewAlert(alertId, decision).then(() => {
      if (window.NidsUI) window.NidsUI.showToast('Alert status updated: ' + labelText);
    });
  }

  function handleConfirmAttack() {
    applyReviewUI(
      'Confirmed Attack',
      'Confirmed Attack (DoS)',
      'bg-[#ECFDF3] border-[#A6F4C5] text-[#027A48]',
      'bg-[#12B76A]',
      'High confidence DoS flood verified from NSL-KDD replay features.'
    );
  }

  function handleFalsePositive() {
    applyReviewUI(
      'False Positive',
      'False Positive (Suppressed)',
      'bg-[#F2F4F7] border-[#CBD5E1] text-[#4B5563]',
      'bg-[#64748B]',
      'Benign traffic pattern verified by analyst.'
    );
  }

  function toggleFeatures() {
    const content = document.getElementById('features-grid-content');
    const btnText = document.getElementById('toggle-features-text');
    const btnIcon = document.getElementById('toggle-features-icon');
    if (!content || !btnText) return;

    const isHidden = content.classList.contains('hidden');
    content.classList.toggle('hidden', !isHidden);
    btnText.innerText = isHidden ? 'Hide' : 'Show all (41)';
    if (btnIcon && window.NidsUI) {
      btnIcon.innerHTML = window.NidsUI.icon(isHidden ? 'expand_less' : 'expand_more', '16px');
    }
  }

  const btnFalsePos = document.getElementById('btn-false-positive');
  const btnConfirm = document.getElementById('btn-confirm-attack');
  const btnSave = document.getElementById('btn-save-review');
  const btnDismissBanner = document.getElementById('btn-dismiss-banner');
  const btnToggleFeatures = document.getElementById('btn-toggle-features');
  const btnNotfoundRetry = document.getElementById('btn-notfound-retry');

  if (btnFalsePos) btnFalsePos.addEventListener('click', handleFalsePositive);
  if (btnConfirm) btnConfirm.addEventListener('click', handleConfirmAttack);
  if (btnSave) btnSave.addEventListener('click', handleConfirmAttack);
  if (btnDismissBanner && banner) {
    btnDismissBanner.addEventListener('click', () => banner.classList.add('hidden'));
  }
  if (btnToggleFeatures) btnToggleFeatures.addEventListener('click', toggleFeatures);
  if (btnNotfoundRetry) {
    btnNotfoundRetry.addEventListener('click', () => {
      window.location.href = 'alerts.html';
    });
  }
});
