/**
 * Profile & Security page interactions.
 * Smooth-scrolls between profile sections from the in-page navigation rail.
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;
  document.querySelectorAll('nav[aria-label="Profile navigation"] a').forEach((anchor) => {
    anchor.addEventListener('click', function (e) {
      e.preventDefault();
      const targetId = this.getAttribute('href');
      const elem = targetId ? document.querySelector(targetId) : null;
      if (elem) {
        elem.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  });
});
