const tree = document.querySelector('#home-tree');
const content = document.querySelector('#home-content');
const selected = document.querySelector('#home-selected');
const notice = document.querySelector('#home-notice');
const copyButton = document.querySelector('#home-copy');
const reshowHiddenButton = document.querySelector('#reshow-hidden');
const hiddenPathsStorageKey = 'cyberpatriot-home-viewer-hidden-paths';
const openDirectories = new Set();
let selectedContent = '';
let selectedUser = null;
let selectedPath = null;
let treeData = {};
const manuallyHiddenPaths = new Set();

try {
  const savedHiddenPaths = JSON.parse(localStorage.getItem(hiddenPathsStorageKey) || '[]');
  if (Array.isArray(savedHiddenPaths)) {
    savedHiddenPaths.filter((item) => typeof item === 'string').forEach((item) => manuallyHiddenPaths.add(item));
  }
} catch (_) { /* Hiding still works for this page if storage is unavailable. */ }

function updateReshowButton() {
  const count = manuallyHiddenPaths.size;
  reshowHiddenButton.textContent = count ? `Reshow hidden items (${count})` : 'Reshow hidden items';
  reshowHiddenButton.disabled = count === 0;
}

function persistHiddenPaths() {
  try { localStorage.setItem(hiddenPathsStorageKey, JSON.stringify([...manuallyHiddenPaths])); } catch (_) { /* Current-page hiding still works. */ }
  updateReshowButton();
}

function hiddenKey(username, path) {
  return `${username}/${path}`;
}

function isHidden(username, path) {
  const key = hiddenKey(username, path);
  for (const hiddenPath of manuallyHiddenPaths) {
    if (key === hiddenPath || key.startsWith(`${hiddenPath}/`)) return true;
  }
  return false;
}

function makeHideButton(username, entry) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'tree-hide-button';
  button.textContent = 'Hide';
  button.setAttribute('aria-label', `Hide ${hiddenKey(username, entry.path)}`);
  button.addEventListener('click', (event) => {
    // The directory summary toggles on click; hiding must not collapse it.
    event.preventDefault();
    event.stopPropagation();
    manuallyHiddenPaths.add(hiddenKey(username, entry.path));
    persistHiddenPaths();
    if (selectedUser === username && selectedPath && (selectedPath === entry.path || selectedPath.startsWith(`${entry.path}/`))) {
      clearSelection();
    }
    notice.textContent = `Hidden ${hiddenKey(username, entry.path)}. Use Reshow hidden items to restore it.`;
    renderTree();
  });
  return button;
}

function renderEntries(entries, parent, username) {
  for (const entry of entries) {
    if (isHidden(username, entry.path)) continue;
    if (entry.kind === 'dir') {
      const details = document.createElement('details');
      const directoryKey = hiddenKey(username, entry.path);
      details.open = openDirectories.has(directoryKey);
      details.addEventListener('toggle', () => {
        if (details.open) openDirectories.add(directoryKey);
        else openDirectories.delete(directoryKey);
      });
      const summary = document.createElement('summary');
      summary.textContent = `📁 ${entry.name}`;
      details.append(summary);
      const children = document.createElement('div');
      children.className = 'tree-child';
      renderEntries(entry.children || [], children, username);
      details.append(children);
      const row = document.createElement('div');
      row.className = 'tree-directory-row';
      row.append(details, makeHideButton(username, entry));
      parent.append(row);
    } else {
      const row = document.createElement('div');
      row.className = 'tree-row';
      if (entry.kind === 'link') row.textContent = `🔗 ${entry.name} (link)`;
      else {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = `📄 ${entry.name}`;
        button.addEventListener('click', () => openFile(username, entry.path));
        if (entry.modified) {
          const indicator = document.createElement('i');
          indicator.className = 'dot modified';
          indicator.setAttribute('title', 'Differs from the baseline copy');
          button.append(indicator);
        }
        row.append(button);
      }
      row.append(makeHideButton(username, entry));
      parent.append(row);
    }
  }
}

function renderTree() {
  tree.replaceChildren();
  for (const [username, entries] of Object.entries(treeData)) {
    const details = document.createElement('details');
    details.open = true;
    const summary = document.createElement('summary');
    summary.textContent = `👤 ${username}`;
    details.append(summary);
    const children = document.createElement('div');
    children.className = 'tree-child';
    renderEntries(entries, children, username);
    details.append(children);
    tree.append(details);
  }
}

function clearSelection() {
  selectedContent = '';
  selectedUser = null;
  selectedPath = null;
  content.textContent = '';
  selected.textContent = 'Select a file';
  copyButton.disabled = true;
}

async function openFile(username, path) {
  content.textContent = 'Loading…';
  selected.textContent = `/${username}/${path}`;
  copyButton.disabled = true;
  try {
    const response = await fetch(`/api/home-viewer/file?user=${encodeURIComponent(username)}&path=${encodeURIComponent(path)}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not open file.');
    selectedContent = data.content;
    selectedUser = username;
    selectedPath = path;
    content.textContent = data.content;
    copyButton.disabled = false;
    notice.textContent = '';
  } catch (error) {
    selectedContent = '';
    selectedUser = null;
    selectedPath = null;
    content.textContent = '';
    notice.textContent = error.message;
  }
}

async function refresh() {
  content.textContent = '';
  selected.textContent = 'Select a file';
  copyButton.disabled = true;
  try {
    const response = await fetch('/api/home-viewer/tree');
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not load home directories.');
    treeData = data;
    renderTree();
    notice.textContent = Object.keys(data).length ? '' : 'No readable home directories found.';
  } catch (error) {
    notice.textContent = error.message;
  }
}

document.querySelector('#home-refresh').addEventListener('click', refresh);
reshowHiddenButton.addEventListener('click', () => {
  manuallyHiddenPaths.clear();
  persistHiddenPaths();
  renderTree();
});
copyButton.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(selectedContent);
    notice.textContent = 'File contents copied.';
  } catch (_) {
    notice.textContent = 'Could not copy file contents.';
  }
});
updateReshowButton();
refresh();
