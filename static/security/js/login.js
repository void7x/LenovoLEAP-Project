document.addEventListener('DOMContentLoaded', () => {
  const timer = document.getElementById('lockout-timer');
  if (!timer) return;
  let remaining = Number(timer.dataset.seconds || 0);
  const tick = () => {
    timer.textContent = String(Math.max(0, remaining));
    if (remaining <= 0) {
      window.location.reload();
      return;
    }
    remaining -= 1;
    window.setTimeout(tick, 1000);
  };
  tick();
});
