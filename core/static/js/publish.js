// SPDX-FileCopyrightText: 2026 Leelsey
// SPDX-License-Identifier: MIT

// The Publish page: fills each finding's checklist-item choice from the checklist picked above it.
(function () {
  var data = document.getElementById('checklist-items');
  var picker = document.getElementById('id_checklist');
  if (!data || !picker) return;
  var items = JSON.parse(data.textContent);
  function fill() {
    var labels = items[picker.value] || [];
    document.querySelectorAll('select.ab-item').forEach(function (select) {
      var wanted = select.value || select.dataset.selected || '';
      select.innerHTML = '';
      select.add(new Option('— choose —', ''));
      labels.forEach(function (text, i) { select.add(new Option(text, String(i))); });
      select.value = wanted;
    });
  }
  picker.addEventListener('change', function () {
    document.querySelectorAll('select.ab-item').forEach(function (s) { s.dataset.selected = ''; s.value = ''; });
    fill();
  });
  fill();
})();
