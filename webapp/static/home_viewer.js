const tree = document.querySelector('#home-tree');
const content = document.querySelector('#home-content');
const selected = document.querySelector('#home-selected');
const notice = document.querySelector('#home-notice');
const copyButton = document.querySelector('#home-copy');
let selectedContent = '';

function addEntries(entries, parent, username) {
  for (const entry of entries) {
    if (entry.kind === 'dir') {
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = `📁 ${entry.name}`;
      details.append(summary);
      const children = document.createElement('div');
      children.className = 'tree-child';
      addEntries(entry.children, children, username);
      details.append(children);
      parent.append(details);
    } else {
      const row = document.createElement('div');
      row.className = 'tree-row';
      if (entry.kind === 'link') row.textContent = `🔗 ${entry.name} (link)`;
      else {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = `📄 ${entry.name}`;
        button.addEventListener('click', () => openFile(username, entry.path));
        row.append(button);
      }
      parent.append(row);
    }
  }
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
    content.textContent = data.content;
    copyButton.disabled = false;
    notice.textContent = '';
  } catch (error) {
    selectedContent = '';
    content.textContent = '';
    notice.textContent = error.message;
  }
}

async function refresh() {
  tree.replaceChildren();
  content.textContent = '';
  selected.textContent = 'Select a file';
  copyButton.disabled = true;
  try {
    const response = await fetch('/api/home-viewer/tree');
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not load home directories.');
    for (const [username, entries] of Object.entries(data)) {
      const details = document.createElement('details');
      details.open = true;
      const summary = document.createElement('summary');
      summary.textContent = `👤 ${username}`;
      details.append(summary);
      const children = document.createElement('div');
      children.className = 'tree-child';
      addEntries(entries, children, username);
      details.append(children);
      tree.append(details);
    }
    notice.textContent = Object.keys(data).length ? '' : 'No readable home directories found.';
  } catch (error) {
    notice.textContent = error.message;
  }
}

document.querySelector('#home-refresh').addEventListener('click', refresh);
copyButton.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(selectedContent);
    notice.textContent = 'File contents copied.';
  } catch (_) {
    notice.textContent = 'Could not copy file contents.';
  }
});
refresh();
