document.addEventListener('DOMContentLoaded', function () {
    const desktop = document.querySelector('.docs-toc');
    const mobile = document.querySelector('.mobile-toc');
    if (!desktop || !mobile) return;

    // Keep a single set of anchors and the same active link across breakpoints.
    const content = desktop.querySelector('.toc-content');
    const compact = window.matchMedia('(max-width: 1100px)');
    const links = new Map();
    content.querySelectorAll('a[href^="#"]').forEach(link => {
        links.set(decodeURIComponent(link.hash.slice(1)), link);
    });
    const headings = Array.from(document.querySelectorAll('.docs-article :is(h2, h3)[id]'))
        .filter(heading => links.has(heading.id));
    if (!headings.length) return;

    // Keep the title and its introduction together above the sticky outline.
    const intro = mobile.nextElementSibling;
    if (intro && intro.matches('p')) intro.after(mobile);
    const currentTitle = mobile.querySelector('.toc-current');
    let active;
    function revealActive() {
        if (!active || (compact.matches && !mobile.open)) return;
        const link = active.getBoundingClientRect();
        const box = content.getBoundingClientRect();
        if (link.top < box.top) content.scrollTop += link.top - box.top;
        else if (link.bottom > box.bottom) content.scrollTop += link.bottom - box.bottom;
    }

    function updateActive() {
        const offset = parseFloat(getComputedStyle(headings[0]).scrollMarginTop) + 2;
        let index = headings.length - 1;
        if (window.scrollY + window.innerHeight < document.documentElement.scrollHeight - 2) {
            while (index > 0 && headings[index].getBoundingClientRect().top > offset) index--;
        }
        const next = links.get(headings[index].id);
        if (active === next) return;
        if (active) {
            active.classList.remove('active');
            active.removeAttribute('aria-current');
        }
        active = next;
        currentTitle.textContent = active.textContent;
        active.classList.add('active');
        active.setAttribute('aria-current', 'location');
        revealActive();
    }

    function placeToc() {
        mobile.open = false;
        (compact.matches ? mobile : desktop).appendChild(content);
        updateActive();
        revealActive();
    }

    mobile.addEventListener('toggle', revealActive);
    mobile.addEventListener('focusout', function (event) {
        if (event.relatedTarget && !mobile.contains(event.relatedTarget)) mobile.open = false;
    });
    document.addEventListener('click', function (event) {
        if (mobile.open && (!mobile.contains(event.target) || event.target.closest('a'))) {
            mobile.open = false;
        }
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape' && mobile.open && !document.querySelector('dialog[open]')) {
            mobile.open = false;
            mobile.querySelector('summary').focus({ preventScroll: true });
        }
    });
    compact.addEventListener('change', placeToc);
    window.addEventListener('scroll', updateActive, { passive: true });
    window.addEventListener('load', updateActive);
    placeToc();
});
