// On a phone, the sidebar is a menu that slides in over the page. Without this script, the navigation is part of the page.
(() => {
  const button = document.querySelector('.menu-button'), sidebar = document.getElementById('sidebar');
  const behind = [document.querySelector('.column'), document.querySelector('.skip-link')];
  const isOpen = () => document.body.classList.contains('menu-open');

  const show = open => {
    document.body.classList.toggle('menu-open', open);
    button.setAttribute('aria-expanded', open);
    behind.forEach(part => { part.inert = open; });
  };
  const close = () => {
    if (!isOpen()) return;
    show(false);
    button.focus({ preventScroll: true });
  };

  button.addEventListener('click', () => {
    show(true);
    (sidebar.querySelector('.nav [aria-current]') ?? sidebar.querySelector('.nav a')).focus();
  });
  document.querySelectorAll('[data-menu-close]').forEach(part => part.addEventListener('click', close));
  sidebar.addEventListener('click', event => { if (event.target.closest('a')) close(); });
  document.addEventListener('keydown', event => { if (event.key === 'Escape') close(); });
  // Turning the phone or widening the window can bring the sidebar back.
  matchMedia('(max-width: 768px), (max-height: 500px) and (pointer: coarse)').addEventListener('change', () => { if (isOpen()) show(false); });
})();
