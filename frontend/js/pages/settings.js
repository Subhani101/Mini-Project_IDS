/**
 * System Settings page interactions.
 * Exposes view-state switcher, notice dismissal, slider sync, and defaults reset.
 */
window.setViewState = function (state) {
  const noticeSaved = document.getElementById('notice-saved');
  const noticeWarning = document.getElementById('notice-warning');
  const btnDefault = document.getElementById('btn-state-default');
  const btnSaved = document.getElementById('btn-state-saved');
  const btnWarning = document.getElementById('btn-state-warning');
  const medInput = document.getElementById('input-thresh-med');

  if (!noticeSaved || !noticeWarning || !btnDefault || !btnSaved || !btnWarning || !medInput) return;

  [btnDefault, btnSaved, btnWarning].forEach((b) => {
    b.className =
      'px-2.5 py-1 text-label-sm font-medium rounded-[3px] text-[#475467] hover:text-[#101828] transition-all';
  });

  if (state === 'saved') {
    noticeSaved.classList.remove('hidden');
    noticeWarning.classList.add('hidden');
    btnSaved.className =
      'px-2.5 py-1 text-label-sm font-medium rounded-[3px] bg-white text-[#027A48] shadow-sm transition-all';
    medInput.value = '0.45';
  } else if (state === 'warning') {
    noticeWarning.classList.remove('hidden');
    noticeSaved.classList.add('hidden');
    btnWarning.className =
      'px-2.5 py-1 text-label-sm font-medium rounded-[3px] bg-white text-[#B42318] shadow-sm transition-all';
    medInput.value = '0.82';
  } else {
    noticeSaved.classList.add('hidden');
    noticeWarning.classList.add('hidden');
    btnDefault.className =
      'px-2.5 py-1 text-label-sm font-medium rounded-[3px] bg-white text-[#101828] shadow-sm transition-all';
    medInput.value = '0.45';
  }
};

window.dismissNotice = function (id) {
  const el = document.getElementById(id);
  if (el) el.classList.add('hidden');
};

window.setSlider = function (val) {
  const slider = document.getElementById('speed-slider');
  const display = document.getElementById('speed-display');
  if (slider && display) {
    slider.value = val;
    display.innerText = val + ' flows/sec';
  }
};

window.resetDefaults = function () {
  window.setSlider(20);
  window.setViewState('default');
};
