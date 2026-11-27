/**
 * Alert Detail page interactions.
 * Loads alert + SHAP explanation via NidsApi and handles review, quarantine, and Admin-only revoke.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var mainView = document.getElementById('view-main');
  var loadingView = document.getElementById('view-loading');
  var notfoundView = document.getElementById('view-notfound');

  var statusPill = document.getElementById('status-pill');
  var statusDot = document.getElementById('status-dot');
  var statusText = document.getElementById('status-text');
  var noteArea = document.getElementById('analyst-note');
  var auditList = document.getElementById('audit-history-list');
  var banner = document.getElementById('inline-alert-banner');
  var inlineSaved = document.getElementById('saved-inline-feedback');

  function showView(stateName) {
    if (mainView) mainView.classList.toggle('hidden', stateName !== 'default');
    if (loadingView) loadingView.classList.toggle('hidden', stateName !== 'loading');
    if (notfoundView) notfoundView.classList.toggle('hidden', stateName !== 'notfound');
  }

  var params = new URLSearchParams(window.location.search);
  var alertId = params.get('id') || 'ALT-2048';

  showView('loading');
  Promise.all([
    window.NidsApi.getAlert(alertId),
    window.NidsApi.getExplanation(alertId),
  ]).then(function (results) {
    var alertRes = results[0];
    if (!alertRes || !alertRes.ok || !alertRes.data) {
      showView('notfound');
      return;
    }
    var a = alertRes.data;
    if (statusText) statusText.textContent = a.status || 'Unreviewed';
    showView('default');
  }).catch(function () {
    showView('notfound');
  });

  function appendAuditRow(labelText) {
    if (!auditList) return;
    var entry = document.createElement('div');
    entry.className = 'flex items-center justify-between text-[#1F2937]';
    var timeSpan = document.createElement('span');
    timeSpan.className = 'font-code-sm text-code-sm font-semibold';
    timeSpan.textContent = new Date().toTimeString().slice(0, 8);
    var descSpan = document.createElement('span');
    var user = (window.NidsAuth && window.NidsAuth.getUserName()) || 'Current User';
    descSpan.textContent = 'Reviewed by ' + user + ': ' + labelText;
    entry.appendChild(timeSpan);
    entry.appendChild(descSpan);
    auditList.appendChild(entry);
  }

  function applyReviewUI(decision, labelText, pillBg, dotColor, defaultNote) {
    if (statusPill) {
      statusPill.className =
        'flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] border text-body-sm font-body-sm ' + pillBg;
    }
    if (statusDot) statusDot.className = 'w-2 h-2 rounded-full ' + dotColor;
    if (statusText) statusText.textContent = labelText;
    if (noteArea && !noteArea.value.trim() && defaultNote) {
      noteArea.value = defaultNote;
    }
    if (banner) banner.classList.remove('hidden');
    if (inlineSaved) inlineSaved.classList.remove('hidden');

    appendAuditRow(labelText);

    window.NidsApi.reviewAlert(alertId, decision, noteArea ? noteArea.value.trim() : '').then(function (res) {
      if (res && res.ok && window.NidsUI) {
        window.NidsUI.showToast('Alert status updated: ' + labelText, 'success');
      }
    });
  }

  function toggleFeatures() {
    var content = document.getElementById('features-grid-content');
    var btnText = document.getElementById('toggle-features-text');
    var btnIcon = document.getElementById('toggle-features-icon');
    if (!content || !btnText) return;
    var isHidden = content.classList.contains('hidden');
    content.classList.toggle('hidden', !isHidden);
    btnText.textContent = isHidden ? 'Hide' : 'Show all (41)';
    if (btnIcon && window.NidsUI) {
      btnIcon.innerHTML = window.NidsUI.icon(isHidden ? 'expand_less' : 'expand_more', '16px');
    }
  }

  var btnFalsePos = document.getElementById('btn-false-positive');
  var btnConfirm = document.getElementById('btn-confirm-attack');
  var btnSave = document.getElementById('btn-save-review');
  var btnDismissBanner = document.getElementById('btn-dismiss-banner');
  var btnToggleFeatures = document.getElementById('btn-toggle-features');
  var btnNotfoundRetry = document.getElementById('btn-notfound-retry');

  if (btnFalsePos) {
    btnFalsePos.addEventListener('click', function () {
      applyReviewUI('False Positive', 'False Positive (Suppressed)', 'bg-[#F2F4F7] border-[#CBD5E1] text-[#4B5563]', 'bg-[#64748B]', 'Benign traffic pattern verified by analyst.');
    });
  }
  if (btnConfirm) {
    btnConfirm.addEventListener('click', function () {
      applyReviewUI('Confirmed Attack', 'Confirmed Attack', 'bg-[#ECFDF3] border-[#A6F4C5] text-[#027A48]', 'bg-[#12B76A]', 'Confirmed malicious flow.');
    });
  }
  if (btnSave) {
    btnSave.addEventListener('click', function () {
      applyReviewUI('Confirmed Attack', 'Confirmed Attack', 'bg-[#ECFDF3] border-[#A6F4C5] text-[#027A48]', 'bg-[#12B76A]', 'Review saved.');
    });
  }
  if (btnDismissBanner && banner) {
    btnDismissBanner.addEventListener('click', function () { banner.classList.add('hidden'); });
  }
  if (btnToggleFeatures) btnToggleFeatures.addEventListener('click', toggleFeatures);
  if (btnNotfoundRetry) {
    btnNotfoundRetry.addEventListener('click', function () { window.location.href = 'alerts.html'; });
  }
});
