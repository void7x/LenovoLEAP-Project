(() => {
  const form = document.getElementById('activity-form');
  if (!form) return;
  const csrf = form.querySelector('[name=csrfmiddlewaretoken]')?.value;
  let lastSent = 0;
  let pending = null;
  let idleTimer = null;
  const idleLimit = 120000;
  const checkIdle = async () => {
    try {
      const response = await fetch(window.location.href, {method: 'GET', credentials: 'same-origin', cache: 'no-store'});
      if (response.redirected) window.location.assign(response.url);
    } catch (_) {}
  };
  const resetIdleTimer = () => {
    window.clearTimeout(idleTimer);
    idleTimer = window.setTimeout(checkIdle, idleLimit);
  };
  const sendActivity = () => {
    const now = Date.now();
    if (now - lastSent < 12000) return;
    lastSent = now;
    fetch(form.action, {
      method: 'POST', credentials: 'same-origin',
      headers: {'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
      body: new FormData(form)
    }).then((response) => {
      if (response.redirected) window.location.assign(response.url);
    }).catch(() => {});
  };
  ['pointerdown', 'keydown', 'touchstart', 'scroll', 'click', 'change'].forEach((name) => {
    document.addEventListener(name, () => {
      resetIdleTimer();
      window.clearTimeout(pending);
      pending = window.setTimeout(sendActivity, 400);
    }, {passive: true});
  });
  resetIdleTimer();
})();
