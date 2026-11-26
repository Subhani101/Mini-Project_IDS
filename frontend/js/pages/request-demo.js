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
    '${window.NidsUI ? window.NidsUI.icon("refresh", "18px") : ""}<span>Submitting Request...</span>';

  setTimeout(function () {
    btn.innerHTML =
      '${window.NidsUI ? window.NidsUI.icon("done", "18px") : ""}<span>Walkthrough Request Recorded</span>';
    btn.classList.remove('bg-primary-container', 'hover:bg-primary');
    btn.classList.add('bg-emerald-700', 'text-white');
    success.classList.remove('hidden');
  }, 750);
};
