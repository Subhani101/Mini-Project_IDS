/**
 * Analyse File page interactions.
 * Validates NSL-KDD CSV uploads, calls NidsApi.analyseFile, and renders real ML classification results.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var sections = {
    upload: document.getElementById('section-upload'),
    progress: document.getElementById('section-progress'),
    results: document.getElementById('section-results'),
    errors: document.getElementById('section-errors'),
  };

  var selectedFile = null;
  var progressInterval = null;
  var lastResult = null;
  var attacksOnly = false;

  function showSection(active) {
    Object.keys(sections).forEach(function (key) {
      if (sections[key]) {
        sections[key].classList.toggle('hidden', key !== active);
      }
    });
  }

  function showValidationError(title, detail) {
    showSection('errors');
    if (!sections.errors) return;
    sections.errors.textContent = '';
    var box = el('div', {
      className: 'bg-[#FEF3F2] border border-[#FECDCA] border-l-4 border-l-[#B42318] rounded-[6px] p-4 flex items-start justify-between',
    }, [
      el('div', {}, [
        el('p', { className: 'text-[14px] font-semibold text-[#B42318]', text: title }),
        el('p', { className: 'text-[14px] text-[#1F2937] mt-1', text: detail }),
      ]),
      el('button', {
        type: 'button',
        id: 'btn-retry-upload',
        className: 'nids-btn-secondary',
        text: 'Try another file',
        onClick: function () { showSection('upload'); },
      }),
    ]);
    sections.errors.appendChild(box);
  }

  function handleFileSelect(input) {
    if (!input.files || !input.files[0]) return;
    selectedFile = input.files[0];
    var btn = document.getElementById('analyse-btn');
    if (btn) {
      btn.classList.remove('opacity-50');
      var label = btn.querySelector('[data-analyse-label]');
      if (label) {
        label.textContent = 'Analyse "' + selectedFile.name.slice(0, 20) + '"';
      }
    }
  }

  var CLASS_COLORS = {
    Normal: '#94A3B8',
    DoS: '#C2410C',
    Probe: '#1D4ED8',
    R2L: '#0F766E',
    U2R: '#A16207',
    Attack: '#B42318',
  };

  function renderTable() {
    var tbody = document.getElementById('res-table-body');
    var footer = document.getElementById('res-table-footer-count');
    var badge = document.getElementById('res-table-badge');
    if (!tbody || !lastResult) return;

    var rows = Array.isArray(lastResult.rows) ? lastResult.rows : [];
    var filtered = attacksOnly ? rows.filter(function (r) { return r.predicted !== 'Normal'; }) : rows;

    tbody.textContent = '';
    if (badge) badge.textContent = filtered.length + ' of ' + Number(lastResult.totalRows || rows.length).toLocaleString('en-US') + ' flows';
    if (footer) footer.textContent = 'Showing ' + filtered.length + ' row(s)' + (rows.length < (lastResult.totalRows || 0) ? ' (preview capped at 200 rows)' : '');

    if (!filtered.length) {
      tbody.appendChild(el('tr', {}, [
        el('td', { colspan: '6', className: 'px-3 py-6 text-center text-[#64748B]', text: 'No matching rows to display.' }),
      ]));
      return;
    }

    filtered.forEach(function (r) {
      var dotColor = CLASS_COLORS[r.predicted] || '#475467';
      var prio = r.priority || 'Normal';
      var prioCls = prio === 'High'
        ? 'bg-[#FEF3F2] text-[#B42318] border-[#FECDCA]'
        : (prio === 'Medium'
          ? 'bg-[#FFFAEB] text-[#B54708] border-[#FEDF89]'
          : (prio === 'Low' ? 'bg-[#ECFDF3] text-[#027A48] border-[#A7F3D0]' : 'bg-[#F2F4F7] text-[#475467] border-[#E4E7EC]'));

      var topFeat = (Array.isArray(r.top_features) && r.top_features.length) ? r.top_features[0] : null;
      var featNode = topFeat
        ? el('span', {}, [
            el('span', { className: 'text-[#101828]', text: topFeat.feature + ' ' }),
            el('span', {
              className: Number(topFeat.contribution) >= 0 ? 'text-[#B42318] font-medium' : 'text-[#027A48] font-medium',
              text: '(' + (Number(topFeat.contribution) >= 0 ? '+' : '') + Number(topFeat.contribution).toFixed(3) + ')',
            }),
          ])
        : el('span', { className: 'text-[#94A3B8]', text: '—' });

      var inspectBtn = r.alert_id
        ? el('button', {
            type: 'button',
            className: 'font-body-sm text-body-sm text-[#1D4ED8] hover:underline font-medium',
            text: 'View',
            onClick: function () {
              window.location.href = 'alert-detail.html?id=' + encodeURIComponent(r.alert_id);
            },
          })
        : el('span', { className: 'text-[#94A3B8]', text: '—' });

      tbody.appendChild(el('tr', { className: 'h-[36px] hover:bg-[#F8FAFC] transition-colors' }, [
        el('td', { className: 'px-3 font-code-table text-code-table text-[#475467]', text: String(r.row) }),
        el('td', { className: 'px-3' }, [
          el('div', { className: 'flex items-center gap-1.5' }, [
            el('span', { className: 'w-2 h-2 rounded-[2px]', style: 'background-color:' + dotColor }),
            el('span', { className: 'font-body-md text-body-md font-medium text-[#101828]', text: r.predicted }),
          ]),
        ]),
        el('td', { className: 'px-3 font-code-table text-code-table text-[#101828] text-right', text: (Number(r.confidence || 0) * 100).toFixed(1) + '%' }),
        el('td', { className: 'px-3 text-center' }, [
          el('span', { className: 'inline-block px-1.5 py-0.5 rounded-[3px] font-label-sm text-label-sm font-semibold border ' + prioCls, text: prio }),
        ]),
        el('td', { className: 'px-3 font-code-table text-code-table text-[#475467]' }, [featNode]),
        el('td', { className: 'px-3 text-right' }, [inspectBtn]),
      ]));
    });
  }

  function renderResults(data) {
    lastResult = data;
    var total = Number(data.totalRows || 0);
    var attacks = Number(data.attacksFound != null ? data.attacksFound : (data.alerts_created || 0));
    var normal = Number(data.allowed_count != null ? data.allowed_count : Math.max(0, total - attacks));
    var prioCounts = data.priorityCounts || { High: 0, Medium: 0, Low: 0 };
    var highCount = Number(prioCounts.High || 0);
    var ms = Number(data.processingTimeMs || 0);
    var rate = total > 0 ? ((attacks / total) * 100).toFixed(1) : '0.0';

    var banner = document.getElementById('results-banner');
    if (banner) {
      banner.textContent = 'ML Analysis Complete · Model: ' + (data.model || 'xgboost') + ' (' + (data.task || '5class') + ') · Upload ID: ' + (data.upload_id || '—');
    }

    var setText = function (id, txt) {
      var n = document.getElementById(id);
      if (n) n.textContent = txt;
    };
    setText('res-total-rows', total.toLocaleString('en-US'));
    setText('res-total-sub', 'File: ' + (data.filename || 'upload.csv'));
    setText('res-attacks-count', attacks.toLocaleString('en-US'));
    setText('res-attacks-rate', rate + '% Rate');
    setText('res-normal-sub', normal.toLocaleString('en-US') + ' Normal baseline flows');
    setText('res-high-count', highCount.toLocaleString('en-US'));
    setText('res-high-sub', attacks.toLocaleString('en-US') + ' alert(s) persisted');
    setText('res-runtime', ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : ms.toFixed(0) + ' ms');
    var throughput = ms > 0 ? Math.round((total / ms) * 1000) : total;
    setText('res-throughput', 'Throughput: ' + throughput.toLocaleString('en-US') + ' flows/sec');

    var classBadge = document.getElementById('res-class-badge');
    var classBars = document.getElementById('res-class-bars');
    var classCounts = data.classCounts || {};
    var classesOrder = data.task === 'binary' ? ['Normal', 'Attack'] : ['Normal', 'DoS', 'Probe', 'R2L', 'U2R'];
    if (classBadge) classBadge.textContent = classesOrder.length + ' CLASSES (' + total.toLocaleString('en-US') + ' TOTAL)';
    if (classBars) {
      classBars.textContent = '';
      classesOrder.forEach(function (cls) {
        var c = Number(classCounts[cls] || 0);
        var pct = total > 0 ? ((c / total) * 100).toFixed(1) : '0.0';
        var color = CLASS_COLORS[cls] || '#475467';
        classBars.appendChild(el('div', { className: 'flex flex-col gap-1' }, [
          el('div', { className: 'flex justify-between font-code-sm text-code-sm' }, [
            el('span', { className: 'text-[#101828] font-medium', text: cls }),
            el('span', { className: 'text-[#475467] font-semibold', text: c.toLocaleString('en-US') + ' (' + pct + '%)' }),
          ]),
          el('div', { className: 'w-full bg-[#F2F4F7] h-2 rounded-[2px] overflow-hidden' }, [
            el('div', { className: 'h-full', style: 'width:' + pct + '%;background-color:' + color }),
          ]),
        ]));
      });
    }

    var prioBadge = document.getElementById('res-prio-badge');
    var prioBars = document.getElementById('res-prio-bars');
    if (prioBadge) prioBadge.textContent = 'FLAGGED INCIDENTS (' + attacks.toLocaleString('en-US') + ' TOTAL)';
    if (prioBars) {
      prioBars.textContent = '';
      [
        { key: 'High', label: 'High Priority', color: '#B42318', desc: 'Severity × confidence above high threshold.' },
        { key: 'Medium', label: 'Medium Priority', color: '#B54708', desc: 'Moderate confidence or mid-severity anomaly.' },
        { key: 'Low', label: 'Low Priority', color: '#027A48', desc: 'Lower severity/confidence flagged activity.' },
      ].forEach(function (p) {
        var c = Number(prioCounts[p.key] || 0);
        var pct = attacks > 0 ? ((c / attacks) * 100).toFixed(1) : '0.0';
        prioBars.appendChild(el('div', { className: 'flex flex-col gap-1.5' }, [
          el('div', { className: 'flex justify-between items-center font-code-sm text-code-sm' }, [
            el('div', { className: 'flex items-center gap-1.5' }, [
              el('span', { className: 'w-2.5 h-2.5 rounded-[2px]', style: 'background-color:' + p.color }),
              el('span', { className: 'text-[#101828] font-semibold', text: p.label }),
            ]),
            el('span', { className: 'font-semibold', style: 'color:' + p.color, text: c + ' (' + pct + '% of threats)' }),
          ]),
          el('div', { className: 'w-full bg-[#F2F4F7] h-2.5 rounded-[2px] overflow-hidden' }, [
            el('div', { className: 'h-full', style: 'width:' + pct + '%;background-color:' + p.color }),
          ]),
          el('span', { className: 'text-[13px] text-[#475467] font-body-sm', text: p.desc }),
        ]));
      });
    }

    renderTable();
  }

  function runProgressAndResults() {
    showSection('progress');
    var width = 20;
    var bar = document.getElementById('progress-bar-fill');
    var label = document.getElementById('progress-percent');
    var task = (document.getElementById('task-select') || {}).value || '5-class';
    var model = (document.getElementById('model-select') || {}).value || 'ensemble';
    var shapBox = document.querySelector('#section-upload input[type="checkbox"]');
    var withShap = shapBox ? !!shapBox.checked : true;

    window.clearInterval(progressInterval);
    progressInterval = window.setInterval(function () {
      if (width >= 90) {
        window.clearInterval(progressInterval);
        window.NidsApi.analyseFile(selectedFile, task, model, withShap).then(function (res) {
          if (bar) bar.style.width = '100%';
          if (label) label.textContent = '100%';
          if (res && res.ok && res.data) {
            renderResults(res.data);
            showSection('results');
            if (window.NidsUI) window.NidsUI.showToast('ML analysis complete (' + res.data.totalRows + ' rows).', 'success');
          } else {
            showValidationError('Analysis failed', (res && res.error) || 'Could not analyse file.');
          }
        });
      } else {
        width = Math.min(90, width + 25);
        if (bar) bar.style.width = width + '%';
        if (label) label.textContent = width + '%';
      }
    }, 60);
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

    var reader = new FileReader();
    reader.onload = function (ev) {
      var text = String(ev.target.result || '');
      var lines = text.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
      if (lines.length === 0) {
        showValidationError('Empty CSV file', 'The uploaded file contains no rows.');
        return;
      }
      var cols = lines[0].split(',').length;
      if (cols < 4) {
        showValidationError(
          'Invalid NSL-KDD schema',
          'Expected NSL-KDD feature columns, but found ' + cols + ' columns.'
        );
        return;
      }
      runProgressAndResults();
    };
    reader.onerror = function () {
      showValidationError('Read error', 'Could not read the selected file in browser.');
    };
    reader.readAsText(selectedFile);
  }

  function downloadSampleCsv(e) {
    e.preventDefault();
    var csv = window.NidsMock && window.NidsMock.sampleCsv ? window.NidsMock.sampleCsv() : '';
    if (!csv) return;
    var blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'nsl_kdd_sample.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function exportResultsCsv() {
    if (!lastResult || !Array.isArray(lastResult.rows)) return;
    var header = 'row,predicted,confidence,priority,top_feature,contribution,alert_id';
    var lines = lastResult.rows.map(function (r) {
      var tf = (Array.isArray(r.top_features) && r.top_features.length) ? r.top_features[0] : {};
      return [
        r.row,
        r.predicted,
        r.confidence,
        r.priority,
        tf.feature || '',
        tf.contribution != null ? tf.contribution : '',
        r.alert_id || '',
      ].join(',');
    });
    var blob = new Blob([header + '\n' + lines.join('\n') + '\n'], { type: 'text/csv;charset=utf-8;' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'nids_results_' + (lastResult.upload_id || 'batch') + '.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  var fileInput = document.getElementById('file-input');
  var analyseBtn = document.getElementById('analyse-btn');
  var cancelBtn = document.getElementById('btn-cancel-upload');
  var sampleLink = document.querySelector('a[href="#download-sample"]');
  var filterBtn = document.getElementById('btn-filter-attacks');
  var filterLabel = document.getElementById('btn-filter-attacks-label');
  var exportBtn = document.getElementById('btn-export-csv');

  if (fileInput) fileInput.addEventListener('change', function () { handleFileSelect(fileInput); });
  if (analyseBtn) analyseBtn.addEventListener('click', validateAndAnalyse);
  if (cancelBtn) {
    cancelBtn.addEventListener('click', function () {
      window.clearInterval(progressInterval);
      showSection('upload');
    });
  }
  if (sampleLink) sampleLink.addEventListener('click', downloadSampleCsv);
  if (filterBtn) {
    filterBtn.addEventListener('click', function () {
      attacksOnly = !attacksOnly;
      if (filterLabel) filterLabel.textContent = attacksOnly ? 'Filter: All rows' : 'Filter: Attacks only';
      renderTable();
    });
  }
  if (exportBtn) exportBtn.addEventListener('click', exportResultsCsv);

  showSection('upload');
});
