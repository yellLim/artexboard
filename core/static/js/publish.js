// SPDX-FileCopyrightText: 2026 Leelsey
// SPDX-License-Identifier: MIT

// The Publish page: shows the Word-only inputs while "Also publish a Word report" is checked, and lets each
// finding's checklist item be picked from a window that lists every item of the chosen checklist with its description.
(function () {
  var data = document.getElementById('checklist-items');
  var picker = document.getElementById('id_checklist');
  var toggle = document.getElementById('id_docx');
  if (!data || !picker || !toggle) return;
  var items = JSON.parse(data.textContent);
  var docxFields = JSON.parse(document.getElementById('docx-fields').textContent);

  function label(i) {
    return [i.category, i.code, i.name].filter(Boolean).join(' · ');
  }

  function showDocx() {
    var on = toggle.checked;
    docxFields.forEach(function (name) {
      var input = document.getElementById('id_' + name);
      var box = input && input.closest('.field');
      if (box) box.hidden = !on;
    });
    document.querySelectorAll('.docx-only').forEach(function (e) { e.hidden = !on; });
  }

  // Each finding keeps its <select> (the value that is submitted); the window sets it.
  function refresh(select) {
    var row = select.closest('td');
    var list = items[picker.value] || [];
    var i = select.value === '' ? -1 : Number(select.value);
    row.querySelector('.item-label').textContent = list[i] ? label(list[i]) : '기타';
  }

  function fill() {
    var list = items[picker.value] || [];
    document.querySelectorAll('select.ab-item').forEach(function (select) {
      var wanted = select.value || select.dataset.selected || '';
      select.innerHTML = '';
      select.add(new Option('기타', ''));
      list.forEach(function (it, i) { select.add(new Option(label(it), String(i))); });
      select.value = wanted;
      select.hidden = true;
      select.closest('td').querySelector('.ab-pick').hidden = false;
      refresh(select);
    });
  }

  var dialog = document.getElementById('item-dialog');
  var search = document.getElementById('item-search');
  var ul = document.getElementById('item-list');
  var current = null;

  function entry(text, detail, value) {
    var li = document.createElement('li');
    var b = document.createElement('button');
    b.type = 'button';
    b.dataset.value = value;
    var t = document.createElement('strong');
    t.textContent = text;
    b.appendChild(t);
    if (detail) {
      var d = document.createElement('span');
      d.textContent = detail;
      b.appendChild(d);
    }
    li.appendChild(b);
    return li;
  }

  function render() {
    var q = search.value.trim().toLowerCase();
    var list = items[picker.value] || [];
    ul.innerHTML = '';
    ul.appendChild(entry('기타 (선택 안 함)', '', ''));
    list.forEach(function (it, i) {
      var hay = [it.category, it.code, it.name, it.description].join(' ').toLowerCase();
      if (!q || hay.indexOf(q) !== -1) ul.appendChild(entry(label(it), it.description, String(i)));
    });
    var chosen = ul.querySelector('button[data-value="' + current.value + '"]');
    if (chosen) chosen.classList.add('chosen');
  }

  document.addEventListener('click', function (event) {
    var open = event.target.closest('.ab-pick');
    if (open) {
      current = open.closest('td').querySelector('select.ab-item');
      search.value = '';
      render();
      dialog.showModal();
      search.focus();
      return;
    }
    if (event.target.id === 'item-close') { dialog.close(); return; }
    var pick = event.target.closest('#item-list button');
    if (pick && current) {
      current.value = pick.dataset.value;
      refresh(current);
      dialog.close();
    }
  });
  search.addEventListener('input', render);

  picker.addEventListener('change', function () {
    document.querySelectorAll('select.ab-item').forEach(function (s) { s.dataset.selected = ''; s.value = ''; });
    fill();
  });
  toggle.addEventListener('change', showDocx);
  fill();
  showDocx();
  // Check a final report's requirements here, before anything is sent: a page the server sends back loses the
  // chosen files. A draft skips the quality gate and the Word inputs, as on the server.
  var form = toggle.closest('form');
  var box = document.getElementById('publish-problems');
  var gate = JSON.parse((document.getElementById('gate-failures') || { textContent: '{}' }).textContent);
  var blocking = gate.blocking || [];
  var acceptable = gate.acceptable || [];
  var inputNames = { site_name: 'Site name', client_name: 'Client name', client_logo: 'Client logo',
                     performer_logo: 'Performer logo', checklist: 'Checklist', opinion: 'Inspector opinion' };

  function problems() {
    var draft = document.getElementById('id_draft');
    if (draft && draft.checked) return [];
    var out = blocking.map(function (g) { return '품질 게이트: ' + g; });
    var accept = document.getElementById('id_accept_unverified');
    var reason = document.getElementById('id_accept_reason');
    if (acceptable.length) {
      if (!accept || !accept.checked) {
        acceptable.forEach(function (g) { out.push('확인이 필요한 항목: ' + g); });
      } else if (!reason || !reason.value.trim()) {
        out.push('확인 사유를 적어 주세요.');
      }
    }
    if (toggle.checked) {
      docxFields.forEach(function (name) {
        var input = document.getElementById('id_' + name);
        if (!input) return;
        var empty = input.type === 'file' ? input.files.length === 0 : !input.value.trim();
        if (empty) out.push('Word 보고서 입력이 필요합니다: ' + (inputNames[name] || name));
      });
    }
    return out;
  }

  if (form && box) {
    form.addEventListener('submit', function (event) {
      var found = problems();
      box.textContent = '';
      if (!found.length) { box.hidden = true; return; }
      event.preventDefault();
      var title = document.createElement('strong');
      title.textContent = '아직 최종 보고서를 발행할 수 없습니다. (선택한 파일은 그대로 유지됩니다.) 아래를 해결하거나 Draft로 발행하세요.';
      var list = document.createElement('ul');
      found.forEach(function (text) {
        var li = document.createElement('li');
        li.textContent = text;
        list.appendChild(li);
      });
      box.appendChild(title);
      box.appendChild(list);
      box.hidden = false;
      box.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  }
})();
