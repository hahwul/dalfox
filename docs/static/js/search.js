(function () {
  var searchData = null;
  var loading = false;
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

  function loadSearchData() {
    if (searchData || loading) return;
    loading = true;
    resultsEl.textContent = '';
    var base = document.querySelector('link[rel="stylesheet"]').href;
    var searchUrl = base.substring(0, base.indexOf('/css/')) + '/search.json';
    fetch(searchUrl)
      .then(function (r) {
        if (!r.ok) throw new Error('Search index unavailable');
        return r.json();
      })
      .then(function (data) {
        searchData = data.filter(function (item) { return inCurrentLang(item.url); })
          .map(function (item) {
            return {
              url: item.url, title: item.title, content: item.content,
              lowerTitle: item.title.toLowerCase(), lowerContent: item.content.toLowerCase()
            };
          });
      })
      .catch(function () {
        if (!overlay.open) return;
        var message = document.createElement('div');
        message.className = 'search-no-results';
        message.setAttribute('role', 'status');
        message.textContent = pageIsKo
          ? '검색 색인을 불러오지 못했습니다. 검색어를 수정하면 다시 시도합니다.'
          : 'Could not load the search index. Edit your query to retry.';
        resultsEl.replaceChildren(message);
      })
      .finally(function () {
        loading = false;
        // Use the latest input once, even if several keys arrived during loading.
        if (searchData && overlay.open) search(input.value);
      });
  }

  function openSearch() {
    input.value = '';
    resultsEl.innerHTML = '';
    activeIndex = -1;
    overlay.showModal();
    loadSearchData();
  }

  var trigger = document.querySelector('.search-trigger');
  if (trigger) {
    trigger.addEventListener('click', openSearch);
    var shortcut = trigger.querySelector('kbd');
    if (shortcut && !/^(Mac|iPhone|iPad|iPod)/.test(navigator.platform)) {
      shortcut.textContent = 'Ctrl K';
    }
  }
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
    // Match against the original text so entities like &amp; or &lt; never
    // shift the match position. Escape each piece only after it is sliced.
    var escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    var re = new RegExp(escaped, 'gi');
    var html = '';
    var last = 0;
    var match;
    while ((match = re.exec(text)) !== null) {
      html += escapeHtml(text.slice(last, match.index));
      html += '<mark>' + escapeHtml(match[0]) + '</mark>';
      last = match.index + match[0].length;
    }
    return html + escapeHtml(text.slice(last));
  }

  function getSnippet(content, query, idx) {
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
    var term = query.trim();
    var q = term.toLowerCase();
    var results = [];
    for (var i = 0; i < searchData.length; i++) {
      var item = searchData[i];
      var titleIdx = item.lowerTitle.indexOf(q);
      var contentIdx = item.lowerContent.indexOf(q);
      if (titleIdx !== -1 || contentIdx !== -1) {
        // Title matches always rank above content-only matches; within each
        // group an earlier match position ranks higher.
        var score = titleIdx !== -1 ? 10000 - titleIdx : -contentIdx;
        results.push({ item: item, score: score, contentIdx: contentIdx });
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
      var snippet = getSnippet(r.content, term, results[j].contentIdx);
      html += '<a class="search-result-item" href="' + r.url + '" data-index="' + j + '">'
        + '<div class="search-result-title">' + highlightMatch(r.title, term) + '</div>'
        + '<div class="search-result-snippet">' + highlightMatch(snippet, term) + '</div>'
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
      if (searchData) search(input.value);
      else loadSearchData();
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
