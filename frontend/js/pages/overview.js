document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  const defaultView = document.getElementById('stateDefault');
  const loadingView = document.getElementById('stateLoading');
  const emptyView = document.getElementById('stateEmpty');

  const replayBtn = document.getElementById('replayBtn');
  const replayText = document.getElementById('replayText');
  const replayIcon = document.getElementById('replayIcon');
  const replayIndicator = document.getElementById('replayIndicator');

  function showView(state) {
    if (defaultView) defaultView.classList.toggle('hidden', state !== 'default');
    if (loadingView) loadingView.classList.toggle('hidden', state !== 'loading');
    if (emptyView) emptyView.classList.toggle('hidden', state !== 'empty');
  }

  // Load recent alerts and summary via data-service
  showView('loading');
  Promise.all([window.NidsData.getStatsSummary(), window.NidsData.getAlerts()])
    .then(([summary, alerts]) => {
      if (!alerts || alerts.length === 0) {
        showView('empty');
      } else {
        showView('default');
      }
    })
    .catch(() => {
      showView('empty');
    });

  let isReplaying = false;
  async function toggleReplay() {
    isReplaying = !isReplaying;
    if (!replayText || !replayIcon || !replayIndicator || !replayBtn) return;
    if (isReplaying) {
      await window.NidsData.startReplay('NSL-KDD Test+', 20);
      replayText.innerText = 'Stop replay';
      replayIcon.classList.add('hidden');
      replayIndicator.classList.remove('hidden');
      replayBtn.classList.add('border-[#16A34A]', 'bg-[#F0FDF4]');
      if (window.NidsUI) window.NidsUI.showToast('NSL-KDD replay started (simulated)');
    } else {
      await window.NidsData.stopReplay();
      replayText.innerText = 'Start replay';
      replayIcon.classList.remove('hidden');
      replayIndicator.classList.add('hidden');
      replayBtn.classList.remove('border-[#16A34A]', 'bg-[#F0FDF4]');
      if (window.NidsUI) window.NidsUI.showToast('NSL-KDD replay stopped');
    }
  }

  if (replayBtn) {
    replayBtn.addEventListener('click', toggleReplay);
  }

  // Time-range segmented buttons active state
  document.querySelectorAll('[data-time-range]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-time-range]').forEach((b) => {
        b.className =
          'px-3 py-1 text-[13px] font-medium text-[#4B5563] hover:text-[#1F2937] hover:bg-[#F2F4F7] rounded-[4px] transition-colors';
      });
      btn.className =
        'px-3 py-1 text-[13px] font-medium bg-[#1D4ED8] text-white rounded-[4px] shadow-sm';
      window.NidsData.getStatsTimeseries(btn.dataset.timeRange);
    });
  });

  // Recent alert rows navigate to alert detail
  document.querySelectorAll('tr[data-alert-href]').forEach((row) => {
    row.addEventListener('click', () => {
      window.location.href = row.dataset.alertHref;
    });
  });
});
