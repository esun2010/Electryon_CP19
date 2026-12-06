// Resize the baseline file list and the split between the safe baseline and
// current VM panes with the two left/right splitters.
// The chosen sizes are remembered in this browser.
(() => {
  const layout = document.querySelector('.baseline-layout');
  const treeSplitter = document.querySelector('#tree-splitter');
  const diffSplitter = document.querySelector('#diff-splitter');
  const treePane = document.querySelector('.baseline-tree');
  const columns = document.querySelector('.diff-columns');
  if (!layout || !treeSplitter || !diffSplitter || !treePane || !columns) return;

  const TREE_KEY = 'cyberpatriot-baseline-tree-width';
  const DIFF_KEY = 'cyberpatriot-baseline-diff-split';
  const MIN_TREE_PX = 180;
  const MAX_TREE_RATIO = 0.6;
  const MIN_DIFF_PERCENT = 20;
  const MAX_DIFF_PERCENT = 80;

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
  const currentDiffPercent = () =>
    Number.parseFloat(getComputedStyle(columns).getPropertyValue('--diff-left')) || 50;

  const setTreePercent = (percent) => {
    const width = layout.getBoundingClientRect().width || 1;
    const pixels = clamp((width * percent) / 100, MIN_TREE_PX, Math.max(MIN_TREE_PX, width * MAX_TREE_RATIO));
    const applied = (pixels / width) * 100;
    layout.style.setProperty('--tree-width', `${applied}%`);
    return applied;
  };
  const setDiffPercent = (percent) => {
    const applied = clamp(percent, MIN_DIFF_PERCENT, MAX_DIFF_PERCENT);
    columns.style.setProperty('--diff-left', `${applied}%`);
    return applied;
  };

  const storedTree = read(TREE_KEY);
  if (Number.isFinite(storedTree)) setTreePercent(storedTree);
  const storedDiff = read(DIFF_KEY);
  if (Number.isFinite(storedDiff)) setDiffPercent(storedDiff);

  const drag = (event, onMove) => {
    if (event.button) return;
    event.preventDefault();
    const startX = event.clientX;
    document.body.classList.add('baseline-resizing');
    const move = (moveEvent) => onMove(moveEvent.clientX - startX);
    const finish = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', finish);
      window.removeEventListener('pointercancel', finish);
      document.body.classList.remove('baseline-resizing');
    };
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', finish);
    window.addEventListener('pointercancel', finish);
  };

  treeSplitter.addEventListener('pointerdown', (event) => {
    const start = currentTreePercent();
    drag(event, (dx) => {
      const width = layout.getBoundingClientRect().width || 1;
      write(TREE_KEY, Math.round(setTreePercent(start + (dx / width) * 100) * 10) / 10);
    });
  });
  diffSplitter.addEventListener('pointerdown', (event) => {
    const start = currentDiffPercent();
    drag(event, (dx) => {
      const width = columns.getBoundingClientRect().width || 1;
      write(DIFF_KEY, Math.round(setDiffPercent(start + (dx / width) * 100) * 10) / 10);
    });
  });

  const addKeyboardResize = (splitter, step, readValue, apply) => {
    splitter.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      apply(readValue() + (event.key === 'ArrowRight' ? step : -step));
    });
  };
  addKeyboardResize(
    treeSplitter,
    2,
    currentTreePercent,
    (percent) => write(TREE_KEY, Math.round(setTreePercent(percent) * 10) / 10),
  );
  addKeyboardResize(diffSplitter, 2, currentDiffPercent, (percent) => write(DIFF_KEY, Math.round(setDiffPercent(percent) * 10) / 10));
})();
