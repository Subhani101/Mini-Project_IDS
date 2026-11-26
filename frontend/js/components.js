/**
 * Shared UI component helpers (toast notifications, tab state styling).
 */
window.NidsUI = {
  showToast(message) {
    const existingToast = document.getElementById('system-toast');
    const existingMsg = document.getElementById('system-toast-msg');
    if (existingToast && existingMsg) {
      existingMsg.textContent = message;
      existingToast.classList.remove('hidden');
      window.clearTimeout(this._toastTimer);
      this._toastTimer = window.setTimeout(() => {
        existingToast.classList.add('hidden');
      }, 3400);
      return;
    }

    let toast = document.getElementById('nids-global-toast');
    if (!toast) {
      toast = document.createElement('div');
      toast.id = 'nids-global-toast';
      toast.className =
        'fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-[6px] bg-[#0F2540] text-white text-[12px] font-medium shadow-md border border-[#1E3A5F]';
      document.body.appendChild(toast);
    }
    toast.textContent = message;
    toast.classList.remove('hidden');
    window.clearTimeout(this._globalToastTimer);
    this._globalToastTimer = window.setTimeout(() => {
      toast.classList.add('hidden');
    }, 3000);
  },
};
