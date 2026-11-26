document.addEventListener('DOMContentLoaded', () => {
  const sections = {
    upload: document.getElementById('section-upload'),
    progress: document.getElementById('section-progress'),
    results: document.getElementById('section-results'),
    errors: document.getElementById('section-errors'),
  };

  const tabs = {
    upload: document.getElementById('tab-upload'),
    progress: document.getElementById('tab-progress'),
    results: document.getElementById('tab-results'),
    errors: document.getElementById('tab-errors'),
  };

  let progressInterval = null;

  function switchState(state) {
    Object.keys(sections).forEach((key) => {
      if (sections[key]) {
        sections[key].classList.toggle('hidden', key !== state);
      }
    });

    Object.keys(tabs).forEach((key) => {
      if (!tabs[key]) return;
      tabs[key].className =
        key === state
          ? 'px-2.5 py-1 rounded-[4px] font-label-sm text-label-sm font-semibold transition-all bg-[#FFFFFF] text-[#101828] shadow-[0_1px_2px_rgba(16,24,40,0.05)] whitespace-nowrap'
          : 'px-2.5 py-1 rounded-[4px] font-label-sm text-label-sm font-medium transition-all text-[#475467] hover:text-[#101828] whitespace-nowrap';
    });
  }

  function handleFileSelect(input) {
    if (input.files && input.files[0]) {
      const btn = document.getElementById('analyse-btn');
      if (!btn) return;
      btn.classList.remove('opacity-50');
      const icon = btn.querySelector('.material-symbols-outlined');
      const label = btn.querySelector('[data-analyse-label]');
      if (icon) icon.textContent = 'play_arrow';
      if (label) {
        label.textContent = `Analyse "${input.files[0].name.substring(0, 16)}..."`;
      }
    }
  }

  function startAnalysis() {
    switchState('progress');
    let width = 72;
    const bar = document.getElementById('progress-bar-fill');
    const label = document.getElementById('progress-percent');

    window.clearInterval(progressInterval);
    progressInterval = window.setInterval(() => {
      if (width >= 100) {
        window.clearInterval(progressInterval);
        window.setTimeout(() => {
          switchState('results');
        }, 400);
      } else {
        width += 4;
        if (bar) bar.style.width = width + '%';
        if (label) label.textContent = width + '%';
      }
    }, 80);
  }

  function cancelUpload() {
    window.clearInterval(progressInterval);
    switchState('upload');
  }

  document.querySelectorAll('[data-analyse-state]').forEach((btn) => {
    btn.addEventListener('click', () => switchState(btn.dataset.analyseState));
  });

  const fileInput = document.getElementById('file-input');
  const analyseBtn = document.getElementById('analyse-btn');
  const cancelBtn = document.getElementById('btn-cancel-upload');

  if (fileInput) {
    fileInput.addEventListener('change', () => handleFileSelect(fileInput));
  }
  if (analyseBtn) {
    analyseBtn.addEventListener('click', startAnalysis);
  }
  if (cancelBtn) {
    cancelBtn.addEventListener('click', cancelUpload);
  }

  document.querySelectorAll('[data-dismiss-error]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (btn.parentElement) btn.parentElement.remove();
    });
  });

  document.querySelectorAll('[data-view-alert]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.location.href = 'alert-detail.html';
    });
  });

  switchState('upload');
});
