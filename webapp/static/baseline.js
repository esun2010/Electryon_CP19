const tree = document.querySelector('#tree');
const left = document.querySelector('#left-lines');
const right = document.querySelector('#right-view');
const editor = document.querySelector('#current');
const save = document.querySelector('#save');
const edit = document.querySelector('#edit');
const meld = document.querySelector('#meld');
const meldPath = document.querySelector('#meld-path');
const notice = document.querySelector('#notice');
const hideSameButton = document.querySelector('#hide-same');

let selected = null;
let selectedSame = false;
let digest = null;
let editing = false;
const hideSameStorageKey = 'cyberpatriot-baseline-hide-same';
let hideSame = false;
let initialMessage = notice.dataset.initialMessage || '';

try { hideSame = localStorage.getItem(hideSameStorageKey) === 'true'; } catch (_) { /* Keep the default visible if storage is unavailable. */ }
hideSameButton.textContent = hideSame ? 'Show same' : 'Hide same';
hideSameButton.setAttribute('aria-pressed', String(hideSame));

function dot(status) {
  const element = document.createElement('i');
  element.className = `dot ${status}`;
  element.title = status;
  return element;
}

function addTree(nodes, parent) {
  let visibleFiles = 0;
  for (const node of nodes) {
    if (node.kind === 'dir') {
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      const children = document.createElement('div');
      summary.textContent = `📁 ${node.name}`;
      (node.statuses || []).forEach((status) => summary.append(dot(status)));
      children.className = 'tree-child';
      const childFiles = addTree(node.children || [], children);
      if (hideSame && node.children?.length && childFiles === 0) continue;
      details.append(summary, children);
      parent.append(details);
      visibleFiles += childFiles;
      continue;
    }

    const isSame = node.kind === 'file' && (node.statuses || []).length === 0;
    if (hideSame && isSame) continue;
    const row = document.createElement('div');
    const button = document.createElement('button');
    row.className = 'tree-row';
    button.type = 'button';
    button.textContent = `${node.kind === 'link' ? '🔗 ' : '📄 '}${node.name}`;
    (node.statuses || []).forEach((status) => button.append(dot(status)));
    if (node.kind === 'link') button.disabled = true;
    else button.addEventListener('click', () => openFile(node.path));
    row.append(button);
    parent.append(row);
    if (node.kind === 'file') visibleFiles += 1;
  }
  return visibleFiles;
}

async function refresh() {
  try {
    const response = await fetch('/api/baseline');
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not compare baseline');
    tree.replaceChildren();
    addTree(data.tree, tree);
    notice.textContent = initialMessage || 'Comparison refreshed.';
    initialMessage = '';
    if (selected) await openFile(selected);
  } catch (error) {
    notice.textContent = error.message;
  }
}

function renderRows(rows) {
  left.replaceChildren();
  right.replaceChildren();
  for (const [leftNumber, leftText, rightNumber, rightText, status] of rows) {
    for (const [host, numberText, content] of [[left, leftNumber, leftText], [right, rightNumber, rightText]]) {
      const line = document.createElement('div');
      const number = document.createElement('span');
      const code = document.createElement('span');
      line.className = `diff-line ${status}`;
      number.className = 'line-number';
      number.textContent = numberText;
      code.className = 'line-text';
      code.textContent = (content || ' ').replace(/[\r\n]+$/g, '') || ' ';
      line.append(number, code);
      host.append(line);
    }
  }
}

function clearSelection() {
  selected = null;
  selectedSame = false;
  digest = null;
  editing = false;
  document.querySelector('#selected').textContent = 'Select a file';
  document.querySelector('#missing').textContent = '';
  left.replaceChildren();
  right.replaceChildren();
  editor.value = '';
  editor.hidden = true;
  right.hidden = false;
  edit.disabled = true;
  save.disabled = true;
  meld.disabled = true;
}

async function openFile(path) {
  try {
    const response = await fetch(`/api/baseline/file?path=${encodeURIComponent(path)}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Cannot open file');
    selected = path;
    selectedSame = data.same;
    digest = data.digest;
    editing = false;
    document.querySelector('#selected').textContent = `/etc/${path}`;
    document.querySelector('#missing').textContent = data.unreadable
      ? 'Current file cannot be read by the dashboard account.'
      : (data.missing ? 'Missing in VM — saving creates this file' : '');
    renderRows(data.rows);
    editor.value = data.current;
    editor.hidden = true;
    right.hidden = false;
    edit.disabled = data.link || data.unreadable;
    edit.textContent = 'Edit';
    save.disabled = data.link || data.unreadable;
    meld.disabled = data.link || data.unreadable || data.missing;
    meldPath.value = path;
  } catch (error) {
    notice.textContent = error.message;
  }
}

document.querySelector('#refresh').addEventListener('click', refresh);
hideSameButton.addEventListener('click', () => {
  hideSame = !hideSame;
  try { localStorage.setItem(hideSameStorageKey, String(hideSame)); } catch (_) { /* Current-page toggle still works. */ }
  hideSameButton.textContent = hideSame ? 'Show same' : 'Hide same';
  hideSameButton.setAttribute('aria-pressed', String(hideSame));
  if (hideSame && selectedSame) clearSelection();
  refresh();
});
edit.addEventListener('click', () => {
  editing = !editing;
  editor.hidden = !editing;
  right.hidden = editing;
  edit.textContent = editing ? 'Preview diff' : 'Edit';
  if (editing) editor.focus();
});
save.addEventListener('click', async () => {
  const response = await fetch('/api/baseline/save', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({path: selected, content: editor.value, digest}),
  });
  const data = await response.json();
  notice.textContent = response.ok ? 'Saved.' : (data.error || 'Save failed');
  if (response.ok) await refresh();
});

refresh();
