document.addEventListener('DOMContentLoaded', () => {
  const defaultView = document.getElementById('stateDefault');
  const loadingView = document.getElementById('stateLoading');
  const emptyView = document.getElementById('stateEmpty');

  const btnDefault = document.getElementById('tabDefault');
  const btnLoading = document.getElementById('tabLoading');
  const btnEmpty = document.getElementById('tabEmpty');

  const replayBtn = document.getElementById('replayBtn');
  const replayText = document.getElementById('replayText');
  const replayIcon = document.getElementById('replayIcon');
  const replayIndicator = document.getElementById('replayIndicator');

  function switchState(state) {
    [btnDefault, btnLoading, btnEmpty].forEach((btn) => {
      if (btn) {
        btn.className = 'px-2 py-1 font-medium text-[#64748B] hover:text-[#101828] rounded-[3px]';
      }
    });

    if (defaultView) defaultView.classList.add('hidden');
    if (loadingView) loadingView.classList.add('hidden');
    if (emptyView) emptyView.classList.add('hidden');

    const activeCls =
      'px-2 py-1 font-medium bg-white text-[#101828] rounded-[3px] shadow-sm border border-[#E2E8F0]';
    if (state === 'default' && defaultView && btnDefault) {
      defaultView.classList.remove('hidden');
      btnDefault.className = activeCls;
    } else if (state === 'loading' && loadingView && btnLoading) {
      loadingView.classList.remove('hidden');
      btnLoading.className = activeCls;
    } else if (state === 'empty' && emptyView && btnEmpty) {
      emptyView.classList.remove('hidden');
      btnEmpty.className = activeCls;
    }
  }

  let isReplaying = false;
  function toggleReplay() {
    isReplaying = !isReplaying;
    if (!replayText || !replayIcon || !replayIndicator || !replayBtn) return;
    if (isReplaying) {
      replayText.innerText = 'Stop replay';
      replayIcon.classList.add('hidden');
      replayIndicator.classList.remove('hidden');
      replayBtn.classList.add('border-[#16A34A]', 'bg-[#F0FDF4]');
    } else {
      replayText.innerText = 'Start replay';
      replayIcon.classList.remove('hidden');
      replayIndicator.classList.add('hidden');
      replayBtn.classList.remove('border-[#16A34A]', 'bg-[#F0FDF4]');
    }
  }

  document.querySelectorAll('[data-overview-state]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchState(btn.dataset.overviewState);
    });
  });

  if (replayBtn) {
    replayBtn.addEventListener('click', toggleReplay);
  }

  // Time-range segmented buttons active state
  document.querySelectorAll('[data-time-range]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-time-range]').forEach((b) => {
        b.className =
          'px-3 py-1 text-[12px] font-medium text-[#475467] hover:text-[#101828] hover:bg-[#F2F4F7] rounded-[4px] transition-colors';
      });
      btn.className =
        'px-3 py-1 text-[12px] font-medium bg-[#1D4ED8] text-white rounded-[4px] shadow-sm';
    });
  });

  // Recent alert rows navigate to alert detail
  document.querySelectorAll('tr[data-alert-href]').forEach((row) => {
    row.addEventListener('click', () => {
      window.location.href = row.dataset.alertHref;
    });
  });
});
