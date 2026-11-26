/**
 * Request Demo & Evaluation page interactions.
 * Handles evaluation form submission state feedback.
 */
window.handleSubmit = function () {
  var btn = document.getElementById('submitBtn');
  var success = document.getElementById('formSuccess');
  if (!btn || !success) return;

  btn.disabled = true;
  btn.innerHTML =
    '<span class="material-symbols-outlined text-[18px] animate-spin">refresh</span><span>Transmitting Evaluation Spec...</span>';

  setTimeout(function () {
    btn.innerHTML =
      '<span class="material-symbols-outlined text-[18px]">done</span><span>Ticket Dispatched #NIDS-2026-POC</span>';
    btn.classList.remove('bg-primary-container', 'hover:bg-primary');
    btn.classList.add('bg-emerald-700', 'text-white');
    success.classList.remove('hidden');
  }, 750);
};
