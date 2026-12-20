// Links and forms inside the shell are loaded by htmx, which replaces only <main>. This keeps the rest of the page right, and
// falls back to a normal page load when the answer doesn't fit the page that is open.
(() => {
  const links = page => [...page.querySelectorAll('.sidebar a')];

  // Differs on the sign-in page, for another user or role, and after an update of Gate.
  const shell = page => [...page.querySelectorAll('link[rel=stylesheet], script[src]'), ...links(page)]
    .map(e => (e.getAttribute('href') ?? e.getAttribute('src')) + e.textContent).join('\n');

  const parse = html => new DOMParser().parseFromString(html, 'text/html');

  const showSection = page => {
    const next = links(page);
    links(document).forEach((link, i) => {
      const current = next[i].getAttribute('aria-current');
      current ? link.setAttribute('aria-current', current) : link.removeAttribute('aria-current');
    });
    document.querySelector('.topbar').replaceChildren(...page.querySelector('.topbar').childNodes);
  };

  // As after a normal page load: at the top, and the next Tab goes into the new content.
  const start = () => {
    window.scrollTo(0, 0);
    const main = document.getElementById('main-content');
    main.scrollTop = 0;
    if (!main.contains(document.activeElement) || document.activeElement === main)
      main.focus({ preventScroll: true });
  };

  const fail = message => {
    const main = document.getElementById('main-content');
    main.querySelector('.request-error')?.remove();
    const callout = document.createElement('p');
    callout.className = 'callout danger request-error';
    callout.setAttribute('role', 'alert');
    callout.textContent = message;
    main.prepend(callout);
    callout.scrollIntoView({ block: 'nearest' });
  };

  document.addEventListener('htmx:beforeSwap', event => {
    const { xhr, requestConfig, pathInfo } = event.detail;
    const isGet = requestConfig.verb === 'get';
    if (xhr.status >= 400) {
      if (isGet) location.assign(xhr.responseURL);
      else fail(`That didn't work (error ${xhr.status}). Reload the page and try again.`);
      return;
    }

    const page = parse(xhr.responseText);
    if (shell(page) === shell(document)) {
      showSection(page);
      return;
    }

    // A page that answers a form directly, such as one with errors in it, can't be loaded again.
    const redirected = xhr.responseURL !== new URL(pathInfo.finalRequestPath, location.href).href;
    if (isGet || redirected || !page.getElementById('main-content')) {
      event.detail.shouldSwap = false;
      location.assign(xhr.responseURL);
    }
  });
  document.addEventListener('htmx:afterSwap', event => {
    if (event.target.id === 'main-content') start();
  });
  document.addEventListener('htmx:sendError', () => fail("Sockless Gate can't be reached. Check the connection and try again."));

  // A form that comes back with errors has the same address, and shouldn't need a second press of Back.
  document.addEventListener('htmx:beforeHistoryUpdate', event => {
    const { history } = event.detail;
    if (new URL(history.path, location.href).href === location.href) history.type = 'replace';
  });

  // Back and Forward. Pages are fetched again, because htmx would otherwise keep them in the browser's storage.
  document.addEventListener('htmx:historyCacheMiss', () => htmx.trigger('.shell', 'htmx:abort'));
  document.addEventListener('htmx:historyCacheMissLoad', event => {
    const page = parse(event.detail.response);
    if (shell(page) === shell(document)) {
      showSection(page);
      return;
    }

    event.detail.swapSpec.swapStyle = 'none';
    location.reload();
  });
  document.addEventListener('htmx:historyCacheMissLoadError', () => location.reload());
  document.addEventListener('htmx:historyRestore', start);
})();
