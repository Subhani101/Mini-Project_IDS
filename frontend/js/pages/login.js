document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    window.location.href = 'overview.html';
    return;
  }

  const loginForm = document.getElementById('loginForm');
  const usernameInput = document.getElementById('username');
  const passwordInput = document.getElementById('password');
  const togglePasswordBtn = document.getElementById('togglePasswordBtn');
  const submitBtn = document.getElementById('submitBtn');
  const btnSpinner = document.getElementById('btnSpinner');
  const btnText = document.getElementById('btnText');
  const alertError = document.getElementById('alert-error');
  const alertLocked = document.getElementById('alert-locked');

  let failedAttempts = 0;
  let lockoutTimer = null;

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

  function clearFeedback() {
    if (alertError) alertError.classList.add('hidden');
    if (alertLocked) alertLocked.classList.add('hidden');
    if (usernameInput) usernameInput.classList.remove('border-[#B42318]');
    if (passwordInput) passwordInput.classList.remove('border-[#B42318]');
  }

  function setLoading(loading) {
    if (btnSpinner) btnSpinner.classList.toggle('hidden', !loading);
    if (btnText) btnText.textContent = loading ? 'Signing in...' : 'Sign in';
    if (submitBtn) submitBtn.disabled = loading;
  }

  function showError(msg) {
    clearFeedback();
    if (alertError) {
      const box = alertError.querySelector('.flex-1') || alertError;
      if (msg && box) box.textContent = msg;
      alertError.classList.remove('hidden');
    }
    if (usernameInput) usernameInput.classList.add('border-[#B42318]');
    if (passwordInput) passwordInput.classList.add('border-[#B42318]');
  }

  function startLockout(seconds) {
    clearFeedback();
    let remaining = seconds;
    if (submitBtn) submitBtn.disabled = true;
    if (usernameInput) usernameInput.disabled = true;
    if (passwordInput) passwordInput.disabled = true;

    const updateLockedText = () => {
      if (alertLocked) {
        const box = alertLocked.querySelector('.flex-1') || alertLocked;
        if (box) {
          box.textContent =
            'Too many failed sign-in attempts. Form locked for ' + remaining + ' seconds.';
        }
        alertLocked.classList.remove('hidden');
      }
    };

    updateLockedText();
    window.clearInterval(lockoutTimer);
    lockoutTimer = window.setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        window.clearInterval(lockoutTimer);
        failedAttempts = 0;
        if (alertLocked) alertLocked.classList.add('hidden');
        if (submitBtn) submitBtn.disabled = false;
        if (usernameInput) usernameInput.disabled = false;
        if (passwordInput) passwordInput.disabled = false;
      } else {
        updateLockedText();
      }
    }, 1000);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    clearFeedback();

    const username = usernameInput ? usernameInput.value.trim() : '';
    const password = passwordInput ? passwordInput.value : '';

    if (!username || !password) {
      showError('Please enter both username and password.');
      return;
    }

    setLoading(true);
    try {
      const result = await window.NidsData.login(username, password);
      if (!result || !result.token) {
        throw new Error('Invalid email or password.');
      }
      if (window.NidsAuth) {
        window.NidsAuth.setSession(result.token, result.user.role, result.user.name);
      }
      window.location.href = 'overview.html';
    } catch (err) {
      setLoading(false);
      failedAttempts += 1;
      if (failedAttempts >= 3) {
        startLockout(60);
      } else {
        showError(
          (err && err.message ? err.message : 'Invalid username or password.') +
            ' (' +
            failedAttempts +
            '/3 attempts)'
        );
      }
    }
  }

  if (togglePasswordBtn) {
    togglePasswordBtn.addEventListener('click', togglePasswordVisibility);
  }
  if (loginForm) {
    loginForm.addEventListener('submit', handleSubmit);
  }
});
