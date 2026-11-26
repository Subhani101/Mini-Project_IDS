document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  const sections = {
    upload: document.getElementById('section-upload'),
    progress: document.getElementById('section-progress'),
    results: document.getElementById('section-results'),
    errors: document.getElementById('section-errors'),
  };

  let selectedFile = null;
  let progressInterval = null;

  function showSection(active) {
    Object.keys(sections).forEach((key) => {
      if (sections[key]) {
        sections[key].classList.toggle('hidden', key !== active);
      }
    });
  }

  function showValidationError(title, detail) {
    showSection('errors');
    if (sections.errors) {
      sections.errors.innerHTML =
        '<div class="bg-[#FEF3F2] border border-[#FECDCA] border-l-4 border-l-[#B42318] rounded-[6px] p-4 flex items-start justify-between">' +
        '<div><p class="text-[14px] font-semibold text-[#B42318]">' +
        title +
        '</p><p class="text-[14px] text-[#1F2937] mt-1">' +
        detail +
        '</p></div>' +
        '<button type="button" id="btn-retry-upload" class="nids-btn-secondary">Try another file</button>' +
        '</div>';
      const retry = document.getElementById('btn-retry-upload');
      if (retry) retry.addEventListener('click', () => showSection('upload'));
    }
  }

  function handleFileSelect(input) {
    if (!input.files || !input.files[0]) return;
    selectedFile = input.files[0];
    const btn = document.getElementById('analyse-btn');
    if (btn) {
      btn.classList.remove('opacity-50');
      const label = btn.querySelector('[data-analyse-label]');
      if (label) {
        label.textContent = 'Analyse "' + selectedFile.name.slice(0, 20) + '"';
      }
    }
  }

  function validateAndAnalyse() {
    if (!selectedFile) {
      showValidationError('No file selected', 'Please choose a .csv file in NSL-KDD format before running analysis.');
      return;
    }
    if (!selectedFile.name.toLowerCase().endsWith('.csv')) {
      showValidationError('Invalid file format', 'Only .csv files are accepted.');
      return;
    }
    if (selectedFile.size > 20 * 1024 * 1024) {
      showValidationError('File too large', 'Maximum allowed file size is 20 MB.');
      return;
    }

    const reader = new FileReader();
    reader.onload = function (ev) {
      const text = String(ev.target.result || '');
      const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length === 0) {
        showValidationError('Empty CSV file', 'The uploaded file contains no rows.');
        return;
      }
      const cols = lines[0].split(',').length;
      if (cols < 41) {
        showValidationError(
          'Invalid NSL-KDD schema',
          'Expected at least 41 NSL-KDD feature columns, but found ' + cols + ' columns.'
        );
        return;
      }
      runProgressAndResults(lines.length);
    };
    reader.onerror = function () {
      showValidationError('Read error', 'Could not read the selected file in browser.');
    };
    reader.readAsText(selectedFile);
  }

  function runProgressAndResults(rowCount) {
    showSection('progress');
    let width = 20;
    const bar = document.getElementById('progress-bar-fill');
    const label = document.getElementById('progress-percent');

    window.clearInterval(progressInterval);
    progressInterval = window.setInterval(() => {
      if (width >= 100) {
        window.clearInterval(progressInterval);
        window.NidsData.analyseFile({ fileName: selectedFile.name, rows: rowCount }).then(() => {
          showSection('results');
        });
      } else {
        width = Math.min(100, width + 16);
        if (bar) bar.style.width = width + '%';
        if (label) label.textContent = width + '%';
      }
    }, 80);
  }

  function downloadSampleCsv(e) {
    e.preventDefault();
    if (!window.NidsMockData || !window.NidsMockData.sampleCsv) return;
    const csv = window.NidsMockData.sampleCsv();
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'nsl_kdd_sample.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  const fileInput = document.getElementById('file-input');
  const analyseBtn = document.getElementById('analyse-btn');
  const cancelBtn = document.getElementById('btn-cancel-upload');
  const sampleLink = document.querySelector('a[href="#download-sample"]');

  if (fileInput) fileInput.addEventListener('change', () => handleFileSelect(fileInput));
  if (analyseBtn) analyseBtn.addEventListener('click', validateAndAnalyse);
  if (cancelBtn) {
    cancelBtn.addEventListener('click', () => {
      window.clearInterval(progressInterval);
      showSection('upload');
    });
  }
  if (sampleLink) sampleLink.addEventListener('click', downloadSampleCsv);

  document.querySelectorAll('[data-view-alert]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.location.href = 'alert-detail.html';
    });
  });

  showSection('upload');
});
