document.addEventListener('DOMContentLoaded', () => {
  const loginForm = document.getElementById('loginForm');
  const usernameInput = document.getElementById('username');
  const passwordInput = document.getElementById('password');
  const togglePasswordBtn = document.getElementById('togglePasswordBtn');
  const submitBtn = document.getElementById('submitBtn');
  const btnSpinner = document.getElementById('btnSpinner');
  const btnText = document.getElementById('btnText');
  const alertError = document.getElementById('alert-error');
  const alertLocked = document.getElementById('alert-locked');
  const stateButtons = document.querySelectorAll('.state-btn');

  function togglePasswordVisibility() {
    if (!passwordInput || !togglePasswordBtn) return;
    if (passwordInput.type === 'password') {
      passwordInput.type = 'text';
      togglePasswordBtn.textContent = 'Hide';
    } else {
      passwordInput.type = 'password';
      togglePasswordBtn.textContent = 'Show';
    }
  }

  function clearAllStates() {
    alertError.classList.add('hidden');
    alertLocked.classList.add('hidden');
    btnSpinner.classList.add('hidden');
    btnText.textContent = 'Sign in';
    submitBtn.disabled = false;
    usernameInput.disabled = false;
    passwordInput.disabled = false;

    usernameInput.classList.remove(
      'ring-2',
      'ring-[#1D4ED8]/20',
      'border-[#1D4ED8]',
      'border-[#B42318]'
    );
    passwordInput.classList.remove(
      'ring-2',
      'ring-[#1D4ED8]/20',
      'border-[#1D4ED8]',
      'border-[#B42318]'
    );
  }

  function setState(state) {
    clearAllStates();

    stateButtons.forEach((btn) =>
      btn.classList.remove('active', 'bg-[#0F2540]', 'text-white', 'border-[#0F2540]')
    );
    const activeBtn = document.getElementById('btn-' + state);
    if (activeBtn) {
      activeBtn.classList.add('active', 'bg-[#0F2540]', 'text-white', 'border-[#0F2540]');
    }

    switch (state) {
      case 'default':
        usernameInput.value = 'sjenkins';
        passwordInput.value = '••••••••••••';
        break;
      case 'focused':
        usernameInput.value = 'sjenkins';
        passwordInput.value = '••••••••••••';
        usernameInput.focus();
        usernameInput.classList.add('border-[#1D4ED8]', 'ring-2', 'ring-[#1D4ED8]/20');
        break;
      case 'loading':
        btnSpinner.classList.remove('hidden');
        btnText.textContent = 'Signing in...';
        submitBtn.disabled = true;
        break;
      case 'error':
        alertError.classList.remove('hidden');
        usernameInput.classList.add('border-[#B42318]');
        passwordInput.classList.add('border-[#B42318]');
        break;
      case 'locked':
        alertLocked.classList.remove('hidden');
        submitBtn.disabled = true;
        usernameInput.disabled = true;
        passwordInput.disabled = true;
        break;
    }
  }

  function triggerSubmit() {
    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    if (!username || !password) {
      setState('error');
      return;
    }
    setState('loading');
    window.setTimeout(() => {
      if (window.NidsAuth) {
        window.NidsAuth.goToOverview();
      } else {
        window.location.href = 'overview.html';
      }
    }, 500);
  }

  stateButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const state = btn.dataset.loginState;
      if (state) setState(state);
    });
  });

  if (togglePasswordBtn) {
    togglePasswordBtn.addEventListener('click', togglePasswordVisibility);
  }

  if (loginForm) {
    loginForm.addEventListener('submit', (e) => {
      e.preventDefault();
      triggerSubmit();
    });
  }
});
