// Shared UI behaviour, loaded on every page.
// Extracted from inline <script> blocks / onclick handlers so the site can ship
// a strict `script-src 'self'` Content-Security-Policy (no 'unsafe-inline').
(function () {
  // The deferred highlighter is only included on pages with code blocks.
  document.addEventListener('DOMContentLoaded', function () {
    if (window.hljs) window.hljs.highlightAll();
  });

  // --- Active nav/sidebar link highlighting ---
  var path = location.pathname.replace(/\/$/, '') || '/';
  document.querySelectorAll('.sidebar-links a, .site-nav a').forEach(function (a) {
    var href = (a.getAttribute('href') || '')
      .replace(/^https?:\/\/[^/]+/, '')
      .replace(/\/$/, '') || '/';
    if (href === path) {
      a.classList.add('active');
      a.setAttribute('aria-current', 'page');
    } else if (a.closest('.site-nav') && href !== '/' && href !== '/ko' && path.indexOf(href + '/') === 0) {
      a.classList.add('active');
    }
  });

  // --- Landing header: transparent over the field, solid once scrolled ---
  var header = document.querySelector('.site-header');
  if (header && document.body.classList.contains('is-landing')) {
    var onScroll = function () { header.classList.toggle('is-scrolled', window.scrollY > 24); };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  // --- Theme toggle (night by default; the choice persists) ---
  var themeBtn = document.querySelector('.theme-toggle');
  var themeMeta = document.querySelector('meta[name="theme-color"]');
  function applyTheme(light) {
    if (light) document.documentElement.setAttribute('data-theme', 'light');
    else document.documentElement.removeAttribute('data-theme');
    if (themeBtn) themeBtn.setAttribute('aria-label', themeBtn.getAttribute(light ? 'data-label-dark' : 'data-label-light'));
    if (themeMeta) themeMeta.setAttribute('content', light ? '#f4f1ea' : '#0b0d16');
    try { localStorage.setItem('dalfox-theme', light ? 'light' : 'dark'); } catch (e) {}
  }
  if (themeBtn) {
    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    themeBtn.setAttribute('aria-label', themeBtn.getAttribute(isLight ? 'data-label-dark' : 'data-label-light'));
    if (themeMeta && isLight) themeMeta.setAttribute('content', '#f4f1ea');
    themeBtn.addEventListener('click', function () {
      applyTheme(document.documentElement.getAttribute('data-theme') !== 'light');
    });
  }

  // Only desktop uses the saved collapse preference. A closed drawer must
  // also leave the tab order, even though it remains mounted off screen.
  var sidebar = document.querySelector('.docs-sidebar');
  var hamburger = document.querySelector('.hamburger');
  var siteOverlay = document.querySelector('.site-overlay');
  var collapseBtn = document.getElementById('sidebar-collapse');
  var expandBtn = document.getElementById('sidebar-expand');
  if (sidebar && hamburger && siteOverlay) {
    var mobile = window.matchMedia('(max-width: 900px)');
    var root = document.documentElement;

    var current = sidebar.querySelector('[aria-current="page"]');
    var group = current && current.closest('.sidebar-section');
    // A reader can close the active section. Focus its visible summary on re-entry.
    function sidebarTarget() {
      return group && group.open ? current : (group || sidebar).querySelector('summary');
    }

    function revealCurrent() {
      if (!sidebar.inert) sidebarTarget().scrollIntoView({ block: 'nearest' });
    }

    function syncSidebar(open) {
      var drawer = mobile.matches && open;
      var visible = mobile.matches ? drawer : !root.classList.contains('sidebar-collapsed');
      sidebar.inert = !visible;
      sidebar.classList.toggle('open', drawer);
      siteOverlay.classList.toggle('active', drawer);
      hamburger.setAttribute('aria-expanded', String(drawer));
      collapseBtn.setAttribute('aria-expanded', String(visible));
      expandBtn.setAttribute('aria-expanded', String(visible));
      document.querySelectorAll('.docs-main, .site-footer, .header-right, .header-logo, .skip-link').forEach(function (el) {
        el.inert = drawer;
      });

      revealCurrent();
      if (drawer) sidebarTarget().focus({ preventScroll: true });
    }

    function setCollapsed(collapsed) {
      root.classList.toggle('sidebar-collapsed', collapsed);
      try {
        localStorage.setItem('dalfox-sidebar-collapsed', collapsed ? '1' : '0');
      } catch (e) {}
      syncSidebar(false);
      (collapsed ? expandBtn : collapseBtn).focus({ preventScroll: true });
    }

    function closeDrawer() {
      syncSidebar(false);
      hamburger.focus({ preventScroll: true });
    }

    collapseBtn.addEventListener('click', function () { setCollapsed(true); });
    expandBtn.addEventListener('click', function () { setCollapsed(false); });
    hamburger.addEventListener('click', function () {
      if (sidebar.classList.contains('open')) closeDrawer();
      else syncSidebar(true);
    });
    siteOverlay.addEventListener('click', closeDrawer);
    sidebar.addEventListener('click', function (e) {
      if (mobile.matches && e.target.closest('a')) closeDrawer();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && sidebar.classList.contains('open') && !document.querySelector('dialog[open]')) {
        closeDrawer();
      }
    });
    mobile.addEventListener('change', function () { syncSidebar(false); });
    syncSidebar(false);
    new ResizeObserver(revealCurrent).observe(sidebar.querySelector('.sidebar-nav'));
  }

  // --- Code blocks: language bar + copy (docs articles only) ---
  var ko = document.documentElement.lang === 'ko';
  document.querySelectorAll('.docs-article pre > code').forEach(function (code) {
    var pre = code.parentNode;
    var m = /language-([\w+-]+)/.exec(code.className);
    var block = document.createElement('div');
    block.className = 'code-block';
    var bar = document.createElement('div');
    bar.className = 'code-toolbar';
    bar.textContent = m ? m[1] : 'text';
    pre.parentNode.insertBefore(block, pre);
    block.append(bar, pre);
    if (!navigator.clipboard) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'code-copy';
    btn.textContent = ko ? '복사' : 'copy';
    btn.addEventListener('click', function () {
      navigator.clipboard.writeText(code.textContent.replace(/\n$/, '')).then(function () {
        btn.classList.add('copied');
        btn.textContent = ko ? '복사됨' : 'copied';
        setTimeout(function () {
          btn.classList.remove('copied');
          btn.textContent = ko ? '복사' : 'copy';
        }, 1500);
      });
    });
    bar.appendChild(btn);
  });

  // --- Tables scroll inside a wrapper instead of shrinking the table box ---
  document.querySelectorAll('.docs-article table').forEach(function (table) {
    var wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
  });

  // --- Prev / next pager, derived from the sidebar order ---
  var pager = document.querySelector('.docs-pager');
  var sideLinks = Array.prototype.slice.call(document.querySelectorAll('.sidebar-links a'));
  var cur = sideLinks.findIndex(function (a) { return a.classList.contains('active'); });
  if (pager && cur !== -1) {
    function cell(a, cls, label) {
      if (!a) return '';
      var title = a.textContent.trim();
      if (a.parentElement === a.closest('ul').firstElementChild) {
        title = a.closest('.sidebar-section').querySelector('.sidebar-title').textContent.trim() + ' ' + title;
      }
      return '<a class="' + cls + '" href="' + a.getAttribute('href') + '">' +
        '<span class="docs-pager-label">' + label + '</span>' +
        '<span class="docs-pager-title">' + title + '</span></a>';
    }
    pager.innerHTML = cell(sideLinks[cur - 1], 'is-prev', pager.getAttribute('data-prev')) +
      cell(sideLinks[cur + 1], 'is-next', pager.getAttribute('data-next'));
    pager.hidden = false;
  }
})();
