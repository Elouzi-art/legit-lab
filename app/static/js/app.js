/* Legit-Lab UI: theme toggle, tabs, copy-to-clipboard, JSON export. No dependencies. */
(function () {
  'use strict';

  var toggle = document.getElementById('theme-toggle');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var dark = document.documentElement.classList.toggle('dark');
      try { localStorage.setItem('ll-theme', dark ? 'dark' : 'light'); } catch (e) {}
    });
  }

  document.querySelectorAll('[role="tablist"]').forEach(function (list) {
    var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
    function activate(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.tabIndex = on ? 0 : -1;
        var panel = document.getElementById(t.getAttribute('aria-controls'));
        if (panel) { panel.hidden = !on; }
      });
      if (focus) { tab.focus(); }
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener('click', function () { activate(tab, false); });
      tab.addEventListener('keydown', function (e) {
        var rtl = document.documentElement.dir === 'rtl';
        var next = (e.key === 'ArrowRight') !== rtl ? 1 : -1;
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          activate(tabs[(i + next + tabs.length) % tabs.length], true);
        }
      });
    });
  });

  document.addEventListener('click', function (e) {
    var copy = e.target.closest('[data-copy]');
    if (copy && navigator.clipboard) {
      navigator.clipboard.writeText(copy.getAttribute('data-copy'));
    }
    var exp = e.target.closest('[data-export]');
    if (exp) {
      var source = document.getElementById(exp.getAttribute('data-export'));
      if (!source) { return; }
      var blob = new Blob([source.textContent], { type: 'application/json' });
      var link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = exp.getAttribute('data-filename') || 'legit-lab-report.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
    }
  });
})();
