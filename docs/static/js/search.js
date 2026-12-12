(function () {
  var searchData = null;
  var activeIndex = -1;
  var overlay = document.getElementById('searchOverlay');
  var input = document.getElementById('searchInput');
  var resultsEl = document.getElementById('searchResults');

  // The site ships one combined search index for all languages. Scope results
  // to the language the reader is currently in, so a Korean page searches
  // Korean docs and an English page searches English docs.
  var pageIsKo = /^\/ko(\/|$)/.test(location.pathname);
  var L = pageIsKo
    ? { none: function (q) { return '"' + q + '"에 대한 검색 결과가 없습니다'; }, navigate: '이동', open: '열기', close: '닫기' }
    : { none: function (q) { return 'No results for "' + q + '"'; }, navigate: 'navigate', open: 'open', close: 'close' };
  function inCurrentLang(url) {
    var path = (url || '').replace(/^https?:\/\/[^/]+/, '');
    return /^\/ko(\/|$)/.test(path) === pageIsKo;
  }

  function loadSearchData(cb) {
    if (searchData) return cb(searchData);
    var base = document.querySelector('link[rel="stylesheet"]').href;
    var searchUrl = base.substring(0, base.indexOf('/css/')) + '/search.json';
    fetch(searchUrl)
      .then(function (r) { return r.json(); })
      .then(function (data) { searchData = data; cb(data); })
      .catch(function () { searchData = []; cb([]); });
  }

  function openSearch() {
    input.value = '';
    resultsEl.innerHTML = '';
    activeIndex = -1;
    overlay.showModal();
    loadSearchData(function () {});
  }

  var trigger = document.querySelector('.search-trigger');
  if (trigger) trigger.addEventListener('click', openSearch);
  overlay.querySelector('.search-close').addEventListener('click', function () {
    overlay.close();
  });
  overlay.addEventListener('click', function (e) {
    if (e.target === overlay) overlay.close();
  });

  document.addEventListener('keydown', function (e) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (overlay.open) overlay.close();
      else openSearch();
    }
  });

  function escapeHtml(s) {
    var d = document.createElement('div');
    d.textContent = s;
    return d.innerHTML;
  }

  function highlightMatch(text, query) {
    if (!query) return escapeHtml(text);
    var escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    var re = new RegExp('(' + escaped + ')', 'gi');
    return escapeHtml(text).replace(re, '<mark>$1</mark>');
  }

  function getSnippet(content, query) {
    var lower = content.toLowerCase();
    var idx = lower.indexOf(query.toLowerCase());
    var start = Math.max(0, idx - 60);
    var end = Math.min(content.length, idx + query.length + 100);
    var snippet = content.substring(start, end).replace(/\s+/g, ' ').trim();
    if (start > 0) snippet = '...' + snippet;
    if (end < content.length) snippet = snippet + '...';
    return snippet;
  }

  function search(query) {
    if (!searchData || !query.trim()) {
      resultsEl.innerHTML = '';
      activeIndex = -1;
      return;
    }
    var q = query.trim().toLowerCase();
    var results = [];
    for (var i = 0; i < searchData.length; i++) {
      var item = searchData[i];
      if (!inCurrentLang(item.url)) continue;
      var titleIdx = item.title.toLowerCase().indexOf(q);
      var contentIdx = item.content.toLowerCase().indexOf(q);
      if (titleIdx !== -1 || contentIdx !== -1) {
        // Title matches always rank above content-only matches; within each
        // group an earlier match position ranks higher.
        var score = titleIdx !== -1 ? 10000 - titleIdx : -contentIdx;
        results.push({ item: item, score: score });
      }
    }
    results.sort(function (a, b) { return b.score - a.score; });
    results = results.slice(0, 10);

    if (results.length === 0) {
      resultsEl.innerHTML = '<div class="search-no-results">' + L.none(escapeHtml(query)) + '</div>';
      activeIndex = -1;
      return;
    }

    var html = '';
    for (var j = 0; j < results.length; j++) {
      var r = results[j].item;
      var snippet = getSnippet(r.content, query.trim());
      html += '<a class="search-result-item" href="' + r.url + '" data-index="' + j + '">'
        + '<div class="search-result-title">' + highlightMatch(r.title, query.trim()) + '</div>'
        + '<div class="search-result-snippet">' + highlightMatch(snippet, query.trim()) + '</div>'
        + '</a>';
    }
    html += '<div class="search-hint"><span><kbd>&uarr;</kbd><kbd>&darr;</kbd> ' + L.navigate + '</span><span><kbd>Enter</kbd> ' + L.open + '</span><span><kbd>ESC</kbd> ' + L.close + '</span></div>';
    resultsEl.innerHTML = html;
    activeIndex = -1;
  }

  function updateActive() {
    var items = resultsEl.querySelectorAll('.search-result-item');
    for (var i = 0; i < items.length; i++) {
      items[i].classList.toggle('active', i === activeIndex);
    }
    if (activeIndex >= 0 && items[activeIndex]) {
      items[activeIndex].scrollIntoView({ block: 'nearest' });
    }
  }

  if (input) {
    input.addEventListener('input', function () {
      loadSearchData(function () { search(input.value); });
    });

    input.addEventListener('keydown', function (e) {
      var items = resultsEl.querySelectorAll('.search-result-item');
      var count = items.length;
      if (!count || e.isComposing) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        activeIndex = (activeIndex + 1) % count;
        updateActive();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        activeIndex = activeIndex <= 0 ? count - 1 : activeIndex - 1;
        updateActive();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (activeIndex >= 0 && items[activeIndex]) {
          window.location.href = items[activeIndex].href;
        } else if (items.length > 0) {
          window.location.href = items[0].href;
        }
      }
    });
  }
})();