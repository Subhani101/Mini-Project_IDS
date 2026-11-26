/**
 * Reports & Compliance page interactions.
 * Handles custom report generation modal triggers and simulated compilation feedback.
 */
document.addEventListener('DOMContentLoaded', () => {
  const openGenBtn = document.getElementById('openGenerateModal');
  const closeGenBtn = document.getElementById('closeGenerateModal');
  const cancelGenBtn = document.getElementById('cancelGenerateBtn');
  const genModal = document.getElementById('generateReportModal');
  const confirmGenBtn = document.getElementById('confirmGenerateBtn');

  function openModal() {
    if (genModal) {
      genModal.classList.remove('hidden');
      genModal.classList.add('flex');
    }
  }

  function closeModal() {
    if (genModal) {
      genModal.classList.add('hidden');
      genModal.classList.remove('flex');
    }
  }

  if (openGenBtn) openGenBtn.addEventListener('click', openModal);
  if (closeGenBtn) closeGenBtn.addEventListener('click', closeModal);
  if (cancelGenBtn) cancelGenBtn.addEventListener('click', closeModal);

  if (genModal) {
    genModal.addEventListener('click', (e) => {
      if (e.target === genModal) closeModal();
    });
  }

  if (confirmGenBtn) {
    confirmGenBtn.addEventListener('click', () => {
      confirmGenBtn.innerHTML =
        '<span class="material-symbols-outlined text-[16px] animate-spin">refresh</span> Compiling Telemetry...';
      confirmGenBtn.classList.add('opacity-80', 'pointer-events-none');
      setTimeout(() => {
        confirmGenBtn.innerHTML =
          '<span class="material-symbols-outlined text-[16px]">check</span> Generated!';
        setTimeout(() => {
          closeModal();
          confirmGenBtn.innerHTML =
            '<span class="material-symbols-outlined text-[16px]">bolt</span><span>Execute &amp; Compile Report</span>';
          confirmGenBtn.classList.remove('opacity-80', 'pointer-events-none');
        }, 800);
      }, 1200);
    });
  }
});
