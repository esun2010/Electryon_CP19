const tree = document.querySelector('#tree');
const baselinePage = document.querySelector('#baseline-page');
const area = baselinePage.dataset.area;
const vmRoot = baselinePage.dataset.vmRoot;
const service = baselinePage.dataset.service || '';
const areaQuery = `area=${encodeURIComponent(area)}${service ? `&service=${encodeURIComponent(service)}` : ''}`;
const serviceVmPath = (path) => {
  const mappings = {
    apache2: ['', '/etc/apache2/'], nginx: ['', '/etc/nginx/'], mariadb: ['', '/etc/mysql/'], sql: ['', '/etc/mysql/'],
    ssh: [['default/', '/etc/default/'], ['pam.d/', '/etc/pam.d/'], ['', '/etc/ssh/']],
    samba: [['default/', '/etc/default/'], ['pam.d/', '/etc/pam.d/'], ['logrotate.d/', '/etc/logrotate.d/'], ['', '/etc/samba/']],
    ftp: [['default/', '/etc/default/'], ['pam.d/', '/etc/pam.d/'], ['logrotate.d/', '/etc/logrotate.d/'], ['', '/etc/']],
    ufw: [['default/', '/etc/default/'], ['logrotate.d/', '/etc/logrotate.d/'], ['lib/ufw/', '/lib/ufw/'], ['usr/lib/ufw/', '/usr/lib/ufw/'], ['', '/etc/ufw/']],
  };
  const mapping = mappings[service];
  if (!mapping) return path;
  if (typeof mapping[0] === 'string') return `${mapping[1]}${path}`;
  const match = mapping.find(([prefix]) => prefix === '' || path.startsWith(prefix));
  return match ? `${match[1]}${path.slice(match[0].length)}` : path;
};
const vmPath = (path) => area === 'serv' ? serviceVmPath(path) : (vmRoot === '/' ? `/${path}` : `${vmRoot}/${path}`);
const left = document.querySelector('#left-lines');
const right = document.querySelector('#right-view');
const editor = document.querySelector('#current');
const save = document.querySelector('#save');
const createFile = document.querySelector('#create-file');
const edit = document.querySelector('#edit');
const meld = document.querySelector('#meld');
const copyCurrentButton = document.querySelector('#copy-current');
const meldPath = document.querySelector('#meld-path');
const notice = document.querySelector('#notice');
const hideSameButton = document.querySelector('#hide-same');
const showExtrasButton = document.querySelector('#show-extras');
const reshowHiddenButton = document.querySelector('#reshow-hidden');
const baselinePaneTitle = document.querySelector('#baseline-pane-title');
const fileList = document.querySelector('#file-list');
const copyFileListButton = document.querySelector('#copy-file-list');

let selected = null;
let selectedSame = false;
let selectedExtra = false;
let digest = null;
let editing = false;
let currentFileContent = '';
const openDirectories = new Set();
const preferenceScope = area === 'serv' ? `${area}-${service}` : area;
const hideSameStorageKey = `cyberpatriot-baseline-${preferenceScope}-hide-same`;
const showExtrasStorageKey = `cyberpatriot-baseline-${preferenceScope}-show-extras`;
const hiddenPathsStorageKey = `cyberpatriot-baseline-${preferenceScope}-hidden-paths`;
let hideSame = false;
let showExtras = true;
let manuallyHiddenPaths = new Set();
let initialMessage = notice.dataset.initialMessage || '';

try {
  const savedHideSame = localStorage.getItem(hideSameStorageKey);
  hideSame = savedHideSame === null ? true : savedHideSame === 'true';
} catch (_) { hideSame = true; }
try {
  const savedShowExtras = localStorage.getItem(showExtrasStorageKey);
  showExtras = savedShowExtras === null ? true : savedShowExtras === 'true';
} catch (_) { /* Keep the default visible if storage is unavailable. */ }
try {
  const savedHiddenPaths = JSON.parse(localStorage.getItem(hiddenPathsStorageKey) || '[]');
  if (Array.isArray(savedHiddenPaths)) manuallyHiddenPaths = new Set(savedHiddenPaths.filter((path) => typeof path === 'string'));
} catch (_) { /* Keep the current page usable if storage is unavailable. */ }
hideSameButton.textContent = hideSame ? 'Show same' : 'Hide same';
hideSameButton.setAttribute('aria-pressed', String(hideSame));
if (showExtrasButton) {
  showExtrasButton.textContent = showExtras ? 'Hide extra files' : 'Show extra files';
  showExtrasButton.setAttribute('aria-pressed', String(showExtras));
}

function updateReshowButton() {
  const count = manuallyHiddenPaths.size;
  reshowHiddenButton.textContent = count ? `Reshow hidden items (${count})` : 'Reshow hidden items';
  reshowHiddenButton.disabled = count === 0;
}

function isManuallyHidden(path) {
  for (const hiddenPath of manuallyHiddenPaths) {
    if (path === hiddenPath || path.startsWith(`${hiddenPath}/`)) return true;
  }
  return false;
}

function persistHiddenPaths() {
  try { localStorage.setItem(hiddenPathsStorageKey, JSON.stringify([...manuallyHiddenPaths])); } catch (_) { /* Current-page hiding still works. */ }
  updateReshowButton();
}

function updateFileList(nodes) {
  const grouped = {modified: [], extra: [], missing: []};
  const visit = (items) => {
    for (const node of items || []) {
      if (node.kind === 'dir') {
        visit(node.children);
      } else if (node.extra) {
        grouped.extra.push(vmPath(node.path));
      } else {
        for (const status of node.statuses || []) {
          if (status === 'modified') grouped.modified.push(vmPath(node.path));
          if (status === 'missing') grouped.missing.push(vmPath(node.path));
        }
      }
    }
  };
  visit(nodes);
  for (const paths of Object.values(grouped)) paths.sort((a, b) => a.localeCompare(b));
  fileList.value = [
    `Modified files (${grouped.modified.length})`,
    ...(grouped.modified.length ? grouped.modified : ['(none)']),
    '',
    `Extra files (${grouped.extra.length})`,
    ...(grouped.extra.length ? grouped.extra : ['(none)']),
    '',
    `Missing files (${grouped.missing.length})`,
    ...(grouped.missing.length ? grouped.missing : ['(none)']),
  ].join('\n');
}

function makeHideButton(path, kind) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'tree-hide-button';
  button.textContent = 'Hide';
  button.setAttribute('aria-label', `Hide ${kind} ${vmPath(path)}`);
  button.addEventListener('click', () => {
    for (const hiddenPath of [...manuallyHiddenPaths]) {
      if (hiddenPath.startsWith(`${path}/`)) manuallyHiddenPaths.delete(hiddenPath);
    }
    manuallyHiddenPaths.add(path);
    persistHiddenPaths();
    if (selected && (selected === path || selected.startsWith(`${path}/`))) clearSelection();
    refresh();
  });
  return button;
}

updateReshowButton();

function dot(status) {
  const element = document.createElement('i');
  element.className = `dot ${status}`;
  element.title = status;
  return element;
}

function addTree(nodes, parent) {
  let visibleFiles = 0;
  for (const node of nodes) {
    if (isManuallyHidden(node.path)) continue;
    if (node.extra && !showExtras) continue;
    if (node.kind === 'dir') {
      const details = document.createElement('details');
      details.dataset.path = node.path;
      details.open = openDirectories.has(node.path);
      details.addEventListener('toggle', () => {
        if (details.open) openDirectories.add(node.path);
        else openDirectories.delete(node.path);
      });
      const summary = document.createElement('summary');
      const children = document.createElement('div');
      summary.textContent = `📁 ${node.name}`;
      (node.statuses || []).forEach((status) => summary.append(dot(status)));
      children.className = 'tree-child';
      const childFiles = addTree(node.children || [], children);
      if (hideSame && node.children?.length && childFiles === 0) continue;
      details.append(summary, children);
      const row = document.createElement('div');
      row.className = 'tree-directory-row';
      row.append(details, makeHideButton(node.path, 'directory'));
      parent.append(row);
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
    else button.addEventListener('click', () => node.extra ? openExtraFile(node.path) : openFile(node.path));
    row.append(button, makeHideButton(node.path, 'file'));
    parent.append(row);
    if (node.kind === 'file') visibleFiles += 1;
  }
  return visibleFiles;
}

async function refresh() {
  try {
    // Always fetch extras for the complete copyable status list. The tree
    // applies the user's show/hide preference locally.
    const response = await fetch(`/api/baseline?${areaQuery}&show_extras=true`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not compare baseline');
    tree.replaceChildren();
    updateFileList(data.tree);
    addTree(data.tree, tree);
    notice.textContent = initialMessage || 'Comparison refreshed.';
    initialMessage = '';
    if (selected) {
      if (selectedExtra) await openExtraFile(selected);
      else await openFile(selected);
    }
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
  selectedExtra = false;
  digest = null;
  editing = false;
  baselinePaneTitle.textContent = 'Safe baseline';
  document.querySelector('#selected').textContent = 'Select a file';
  document.querySelector('#missing').textContent = '';
  left.replaceChildren();
  right.replaceChildren();
  editor.value = '';
  currentFileContent = '';
  editor.hidden = true;
  right.hidden = false;
  edit.disabled = true;
  save.disabled = true;
  createFile.disabled = true;
  meld.disabled = true;
  copyCurrentButton.disabled = true;
}

async function openFile(path) {
  try {
    const response = await fetch(`/api/baseline/file?${areaQuery}&path=${encodeURIComponent(path)}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Cannot open file');
    selected = path;
    selectedSame = data.same;
    selectedExtra = false;
    digest = data.digest;
    editing = false;
    currentFileContent = data.current;
    baselinePaneTitle.textContent = 'Safe baseline';
    document.querySelector('#selected').textContent = data.vm_path || vmPath(path);
    document.querySelector('#missing').textContent = data.unreadable
      ? 'Current file cannot be read by the dashboard account.'
      : (data.missing ? 'Missing in VM — saving creates this file' : (data.binary ? 'Binary file; use Meld to compare. Binary editing is disabled.' : ''));
    renderRows(data.rows);
    editor.value = data.current;
    editor.hidden = true;
    right.hidden = false;
    edit.disabled = data.link || data.unreadable || data.binary;
    edit.textContent = 'Edit';
    save.disabled = data.link || data.unreadable || data.binary;
    createFile.disabled = data.link || data.unreadable || data.binary || !data.missing;
    meld.disabled = data.link || data.unreadable || data.missing;
    copyCurrentButton.disabled = data.unreadable || data.missing || data.binary;
    meldPath.value = path;
  } catch (error) {
    notice.textContent = error.message;
  }
}

function renderExtraContent(content) {
  left.replaceChildren();
  const placeholder = document.createElement('div');
  placeholder.className = 'extra-placeholder';
  placeholder.textContent = 'Not in baseline';
  left.append(placeholder);
  right.replaceChildren();
  const lines = content ? content.replace(/\r\n/g, '\n').split('\n') : [];
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  lines.forEach((text, index) => {
    const line = document.createElement('div');
    const number = document.createElement('span');
    const code = document.createElement('span');
    line.className = 'diff-line added';
    number.className = 'line-number';
    number.textContent = String(index + 1);
    code.className = 'line-text';
    code.textContent = text || ' ';
    line.append(number, code);
    right.append(line);
  });
}

async function openExtraFile(path) {
  try {
    const response = await fetch(`/api/baseline/extra-file?${areaQuery}&path=${encodeURIComponent(path)}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Cannot open extra file');
    selected = path;
    selectedSame = false;
    selectedExtra = true;
    digest = data.digest;
    editing = false;
    currentFileContent = data.current;
    baselinePaneTitle.textContent = 'Not in baseline';
    document.querySelector('#selected').textContent = data.vm_path || vmPath(path);
    document.querySelector('#missing').textContent = data.unreadable
      ? 'This extra file cannot be read by the dashboard account.'
      : 'Extra file in the VM; no trusted baseline copy exists.';
    renderExtraContent(data.current);
    editor.hidden = true;
    right.hidden = false;
    edit.disabled = true;
    edit.textContent = 'Edit';
    save.disabled = true;
    createFile.disabled = true;
    meld.disabled = true;
    copyCurrentButton.disabled = data.unreadable;
    meldPath.value = '';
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
showExtrasButton?.addEventListener('click', () => {
  showExtras = !showExtras;
  try { localStorage.setItem(showExtrasStorageKey, String(showExtras)); } catch (_) { /* Current-page toggle still works. */ }
  showExtrasButton.textContent = showExtras ? 'Hide extra files' : 'Show extra files';
  showExtrasButton.setAttribute('aria-pressed', String(showExtras));
  if (!showExtras && selectedExtra) clearSelection();
  refresh();
});
reshowHiddenButton.addEventListener('click', () => {
  manuallyHiddenPaths.clear();
  persistHiddenPaths();
  refresh();
});
copyFileListButton.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(fileList.value);
    notice.textContent = 'File list copied.';
  } catch (_) {
    fileList.focus();
    fileList.select();
    notice.textContent = 'Select and copy the file list.';
  }
});
copyCurrentButton.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(currentFileContent);
    notice.textContent = 'Current VM file copied.';
  } catch (_) {
    const temporary = document.createElement('textarea');
    temporary.value = currentFileContent;
    temporary.setAttribute('readonly', '');
    temporary.style.position = 'fixed';
    temporary.style.opacity = '0';
    document.body.append(temporary);
    temporary.select();
    const copied = document.execCommand('copy');
    temporary.remove();
    notice.textContent = copied ? 'Current VM file copied.' : 'Could not copy the current VM file.';
  }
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
    body: JSON.stringify({area, service, path: selected, content: editor.value, digest}),
  });
  const data = await response.json();
  notice.textContent = response.ok ? 'Saved.' : (data.error || 'Save failed');
  if (response.ok) await refresh();
});
createFile.addEventListener('click', async () => {
  const response = await fetch('/api/baseline/create-file', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({area, service, path: selected}),
  });
  const data = await response.json();
  notice.textContent = response.ok ? 'Created from the safe baseline.' : (data.error || 'File creation failed');
  if (response.ok) await refresh();
});

refresh();
