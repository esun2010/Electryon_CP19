// Resize the baseline file list and the file content with the two splitters.
// The chosen sizes are remembered in this browser.
(() => {
  const layout = document.querySelector('.baseline-layout');
  const treeSplitter = document.querySelector('#tree-splitter');
  const contentSplitter = document.querySelector('#content-splitter');
  const treePane = document.querySelector('.baseline-tree');
  const contentView = document.querySelector('#left-lines');
  if (!layout || !treeSplitter || !contentSplitter || !treePane || !contentView) return;

  const TREE_KEY = 'cyberpatriot-baseline-tree-width';
  const HEIGHT_KEY = 'cyberpatriot-baseline-content-height';
  const MIN_TREE_PX = 180;
  const MAX_TREE_RATIO = 0.6;
  const MIN_CONTENT_PX = 160;
  const MAX_CONTENT_RATIO = 0.92;

  const clamp = (value, low, high) => Math.min(Math.max(value, low), high);
  const read = (key) => {
    try {
      return Number.parseFloat(localStorage.getItem(key));
    } catch {
      return Number.NaN;
    }
  };
  const write = (key, value) => {
    try {
      localStorage.setItem(key, String(value));
    } catch {
      /* storage can be unavailable in private browsing */
    }
  };
  const currentTreePercent = () =>
    Number.parseFloat(getComputedStyle(layout).getPropertyValue('--tree-width')) || 26;
  const currentContentHeight = () =>
    Number.parseFloat(getComputedStyle(layout).getPropertyValue('--diff-height')) ||
    contentView.getBoundingClientRect().height ||
    320;

  const setTreePercent = (percent) => {
    const width = layout.getBoundingClientRect().width || 1;
    const pixels = clamp((width * percent) / 100, MIN_TREE_PX, Math.max(MIN_TREE_PX, width * MAX_TREE_RATIO));
    const applied = (pixels / width) * 100;
    layout.style.setProperty('--tree-width', `${applied}%`);
    return applied;
  };
  const setContentHeight = (pixels) => {
    const applied = clamp(pixels, MIN_CONTENT_PX, Math.max(MIN_CONTENT_PX, window.innerHeight * MAX_CONTENT_RATIO));
    layout.style.setProperty('--diff-height', `${applied}px`);
    return applied;
  };

  const storedTree = read(TREE_KEY);
  if (Number.isFinite(storedTree)) setTreePercent(storedTree);
  const storedHeight = read(HEIGHT_KEY);
  if (Number.isFinite(storedHeight)) setContentHeight(storedHeight);

  const drag = (event, orientation, onMove) => {
    if (event.button) return;
    event.preventDefault();
    const startX = event.clientX;
    const startY = event.clientY;
    document.body.classList.add('baseline-resizing');
    document.body.classList.toggle('baseline-resizing-rows', orientation === 'rows');
    const move = (moveEvent) => onMove(moveEvent.clientX - startX, moveEvent.clientY - startY);
    const finish = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', finish);
      window.removeEventListener('pointercancel', finish);
      document.body.classList.remove('baseline-resizing', 'baseline-resizing-rows');
    };
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', finish);
    window.addEventListener('pointercancel', finish);
  };

  treeSplitter.addEventListener('pointerdown', (event) => {
    const start = currentTreePercent();
    drag(event, 'columns', (dx) => {
      const width = layout.getBoundingClientRect().width || 1;
      write(TREE_KEY, Math.round(setTreePercent(start + (dx / width) * 100) * 10) / 10);
    });
  });
  contentSplitter.addEventListener('pointerdown', (event) => {
    const start = currentContentHeight();
    drag(event, 'rows', (dx, dy) => {
      write(HEIGHT_KEY, Math.round(setContentHeight(start + dy)));
    });
  });

  const addKeyboardResize = (splitter, orientation, step) => {
    splitter.addEventListener('keydown', (event) => {
      const back = orientation === 'columns' ? 'ArrowLeft' : 'ArrowUp';
      const forward = orientation === 'columns' ? 'ArrowRight' : 'ArrowDown';
      if (event.key !== back && event.key !== forward) return;
      event.preventDefault();
      const delta = event.key === forward ? step : -step;
      if (orientation === 'columns') {
        write(TREE_KEY, Math.round(setTreePercent(currentTreePercent() + delta) * 10) / 10);
      } else {
        write(HEIGHT_KEY, Math.round(setContentHeight(currentContentHeight() + delta)));
      }
    });
  };
  addKeyboardResize(treeSplitter, 'columns', 2);
  addKeyboardResize(contentSplitter, 'rows', 24);
})();
