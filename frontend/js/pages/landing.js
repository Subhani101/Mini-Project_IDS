/**
 * Public Landing page interactions.
 * Animates the live flows/hr counter in the hero telemetry preview.
 */
(function () {
  var authLink = document.getElementById('landing-auth-link');
  if (authLink && window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    authLink.textContent = 'Go to dashboard';
    authLink.href = window.NidsAuth.homeUrl();
  }

  var counter = document.getElementById('live-flows-counter');
  if (!counter) return;
  var base = 48210;
  setInterval(function () {
    base += Math.floor(Math.random() * 7) + 1;
    counter.textContent = base.toLocaleString('en-US');
  }, 2800);
})();
