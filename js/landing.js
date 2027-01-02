// The landing shares the header with docs, but its mobile menu is the top nav.
(function () {
  var button = document.querySelector('[aria-controls="landing-nav"]');
  var menu = document.getElementById('landing-nav');
  if (!button || !menu) return;
  function isOpen() { return button.getAttribute('aria-expanded') === 'true'; }
  function close() { button.setAttribute('aria-expanded', 'false'); }
  button.addEventListener('click', function () {
    button.setAttribute('aria-expanded', String(!isOpen()));
    if (isOpen()) menu.querySelector('a').focus({ preventScroll: true });
  });
  function closeOutside(event) {
    if (isOpen() && !button.contains(event.target) && !menu.contains(event.target)) close();
  }
  menu.addEventListener('click', close);
  document.addEventListener('click', closeOutside);
  document.addEventListener('focusin', closeOutside);
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && isOpen()) {
      close();
      button.focus({ preventScroll: true });
      event.preventDefault();
    }
  });
  window.matchMedia('(max-width: 900px)').addEventListener('change', close);
})();

// Landing page install widget (copy button + package-manager dropdown).
// Extracted from the inline <script> in landing.html so the page can ship a
// strict `script-src 'self'` Content-Security-Policy (no 'unsafe-inline').
(function () {
  var wrap = document.querySelector('.hero-install');
  if (!wrap) return;
  var code = wrap.querySelector('code');

  var copyBtn = wrap.querySelector('.hero-install-copy');
  if (copyBtn && code) {
    // The idle label is read once at setup, never from the button itself: a
    // click that lands during the success state would otherwise save the
    // temporary "copied" text as the label to restore.
    var copyLabel = copyBtn.textContent;
    var copyResetTimer;
    copyBtn.addEventListener('click', function () {
      navigator.clipboard.writeText(code.textContent.trim()).then(function () {
        copyBtn.classList.add('copied');
        copyBtn.textContent = document.documentElement.lang === 'ko' ? '복사됨' : 'copied';
        clearTimeout(copyResetTimer);
        copyResetTimer = setTimeout(function () {
          copyBtn.classList.remove('copied');
          copyBtn.textContent = copyLabel;
        }, 1500);
      });
    });
  }

  var pm = wrap.querySelector('.hero-install-pm');
  if (pm && code) {
    var btn = pm.querySelector('.hero-install-pm-btn');
    var label = pm.querySelector('.hero-install-pm-label');
    var options = pm.querySelectorAll('[role="option"]');

    function close() {
      pm.classList.remove('open');
      btn.setAttribute('aria-expanded', 'false');
    }

    btn.addEventListener('click', function (e) {
      e.stopPropagation();
      if (pm.classList.contains('open')) {
        close();
      } else {
        pm.classList.add('open');
        btn.setAttribute('aria-expanded', 'true');
      }
    });

    options.forEach(function (opt) {
      opt.addEventListener('click', function () {
        options.forEach(function (o) {
          o.classList.remove('is-selected');
          o.setAttribute('aria-selected', 'false');
        });
        opt.classList.add('is-selected');
        opt.setAttribute('aria-selected', 'true');
        code.textContent = opt.getAttribute('data-cmd');
        if (label) label.textContent = opt.getAttribute('data-label');
        close();
      });
    });

    document.addEventListener('click', function (e) {
      if (!pm.contains(e.target)) close();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') close();
    });
  }
})();

// The field sinks as the strips slide over it, and each strip reveals as it
// enters the viewport. Both are skipped under prefers-reduced-motion, and the
// hidden state lives behind html.motion-on so no-JS visitors see everything.
(function () {
  var field = document.querySelector('.field');
  if (!field) return;
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  var header = document.querySelector('.site-header');
  // On short screens, let readers reach the last link before pinning the field.
  var overflow = 0, coveredAt = 0, ticking = false, lastP = '';
  function sizeField() {
    overflow = Math.max(0, field.offsetHeight - window.innerHeight);
    coveredAt = field.offsetHeight - (header ? header.offsetHeight : 0);
    field.style.top = -overflow + 'px';
    update();
  }
  new ResizeObserver(sizeField).observe(field);
  window.addEventListener('resize', sizeField);
  reduced.addEventListener('change', update);
  sizeField();
  // is-sinking gates the costly blur filter to the transition itself;
  // is-covered hides the field entirely (no paint, no compositing) and tells
  // fox.js to stop its loop. Writes are skipped when nothing changed, since
  // scroll keeps firing long after the field is gone.
  function update() {
    ticking = false;
    var h = field.offsetHeight - overflow || 1;
    var p = reduced.matches ? 0 : Math.min(1, Math.max(0, (window.scrollY - overflow) / (h * 0.85)));
    // Even without the fade, the sticky canvas can be playing behind the strips.
    field.classList.toggle('is-covered', reduced.matches ? window.scrollY >= coveredAt : p >= 1);
    var ps = p.toFixed(3);
    if (ps === lastP) return;
    lastP = ps;
    field.style.setProperty('--field-p', ps);
    field.classList.toggle('is-sinking', p > 0);
  }
  window.addEventListener('scroll', function () {
    if (!ticking) { ticking = true; requestAnimationFrame(update); }
  }, { passive: true });

  if (!('IntersectionObserver' in window)) return;
  var strips = document.querySelectorAll('.strip');
  if (!strips.length) return;
  function syncReveals() {
    document.documentElement.classList.toggle('motion-on', !reduced.matches);
  }
  reduced.addEventListener('change', syncReveals);
  syncReveals();
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (!e.isIntersecting) return;
      e.target.classList.add('in-view');
      io.unobserve(e.target);
    });
  }, { rootMargin: '0px 0px -18% 0px', threshold: 0.12 });
  strips.forEach(function (el) { io.observe(el); });
})();
