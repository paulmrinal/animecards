'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const THEME_CACHE_KEY = 'animecards_theme_pref';

  const TRASH_SVG =
    '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="currentColor" ' +
    'stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">' +
    '<path stroke-linecap="round" stroke-linejoin="round" ' +
    'd="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 ' +
    '4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>';

  const STANDARD_STAGE_LABELS = [
    'Opening & Early Scenes',
    'Mid-Episode',
    'Climax & Ending',
  ];

  const DEEP_STAGE_LABELS = [
    'Cold Open & Title',
    'School & Daily Life',
    'Early Encounter/Park',
    'Mid-Episode Turning Point',
    'Climax & Emotional Peak',
    'Ending & Outro',
  ];

  function $(id) {
    return document.getElementById(id);
  }

  function createSvgNode(svgMarkup) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(svgMarkup, 'image/svg+xml');
    return document.importNode(doc.documentElement, true);
  }

  // ---------------------------------------------------------------------------
  // Runtime State (all auth/CSRF kept strictly in memory, never localStorage)
  // ---------------------------------------------------------------------------
  let csrfToken = '';
  let currentUsername = '';
  let isAuthenticated = false;
  let allowRegistration = true;
  let authMode = 'login';
  let geminiConfigured = false;

  let state = {
    episodes: [],
    words: [],
    streak: 1,
    lastStudyDate: null,
    totalReviews: 0,
    activeEpisodeId: null,
    activeDeckLabel: null,
    activeIndex: 0,
    theme: 'system',
    sessions: [],
  };

  let activeTab = 'study';
  let activeEpisodeId = null;
  let studyDeckName = 'Study';
  let studyQueueIds = [];
  let studyIndex = 0;
  let isFlipped = false;
  let isAnimating = false;
  let masterMode = 'words';
  let masterStatusFilter = 'all';
  let selectedWordIds = new Set();
  let generateDepth = 'standard';
  let uploadedSubtitleFilename = '';
  const miningEpisodeIds = new Set();
  let positionSaveTimer = null;

  // ---------------------------------------------------------------------------
  // Sync Status & Toast Banner
  // ---------------------------------------------------------------------------
  let bannerTimer = null;

  function showBanner(msg, type) {
    const el = $('statusBanner');
    if (!el) return;
    const tone =
      type === 'success' || type === 'error' || type === 'info' ? type : 'info';
    el.className = `status-banner tone-${tone}`;
    el.textContent = String(msg || '');
    if (bannerTimer) clearTimeout(bannerTimer);
    bannerTimer = setTimeout(() => {
      el.classList.add('hidden');
    }, 4200);
  }

  function setSyncState(mode, label) {
    const pill = $('syncPill');
    const txt = $('syncText');
    if (!pill || !txt) return;
    pill.classList.remove('is-saving', 'is-error');
    if (mode === 'saving') pill.classList.add('is-saving');
    if (mode === 'error') pill.classList.add('is-error');
    txt.textContent = label || (mode === 'saving' ? 'Saving…' : mode === 'error' ? 'Sync Error' : 'Synced');
  }

  // ---------------------------------------------------------------------------
  // Theme Handling (visual preference only; synced to server when logged in)
  // ---------------------------------------------------------------------------
  function applyTheme(theme) {
    const prefersDark =
      window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
    const isDark = theme === 'dark' || (theme === 'system' && prefersDark);
    document.documentElement.classList.toggle('dark', isDark);
    document.documentElement.classList.toggle('light', !isDark);
    const meta = $('themeColorMeta');
    if (meta) meta.setAttribute('content', isDark ? '#0b0f19' : '#fff5f7');
    try {
      if (theme === 'dark' || theme === 'light') {
        localStorage.setItem(THEME_CACHE_KEY, theme);
      }
    } catch (_err) {
      // Ignore private-mode storage restrictions.
    }
  }

  function initTheme() {
    try {
      const saved = localStorage.getItem(THEME_CACHE_KEY);
      if (saved === 'dark' || saved === 'light') {
        applyTheme(saved);
        return;
      }
    } catch (_err) {
      // Ignore storage access errors.
    }
    applyTheme('system');
  }

  initTheme();

  // ---------------------------------------------------------------------------
  // Same-Origin API Client (HttpOnly Cookie + X-CSRF-Token)
  // ---------------------------------------------------------------------------
  async function apiRequest(path, options) {
    const opts = options || {};
    const method = (opts.method || 'GET').toUpperCase();
    const headers = {};
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      if (csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
      }
    }
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });

    if (res.status === 401 && isAuthenticated && !path.startsWith('/api/auth/')) {
      handleSessionExpired();
      throw new Error('Your session expired. Please sign in again.');
    }

    let data = {};
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) {
      try {
        data = await res.json();
      } catch (_err) {
        data = {};
      }
    }

    if (!res.ok) {
      throw new Error(
        (data && data.error) || `Request failed (${res.status}).`
      );
    }
    return data;
  }

  function handleSessionExpired() {
    isAuthenticated = false;
    currentUsername = '';
    csrfToken = '';
    selectedWordIds.clear();
    studyQueueIds = [];
    showAuthView();
    bootstrapSession();
    showBanner('Session expired. Please sign in again.', 'info');
  }

  // ---------------------------------------------------------------------------
  // Accessible Confirmation Dialog & Account Dialog
  // ---------------------------------------------------------------------------
  let pendingConfirmResolve = null;
  let lastFocusedBeforeModal = null;

  function openConfirmModal({ title, message, confirmLabel }) {
    const dialog = $('confirmDialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
      return Promise.resolve(false);
    }
    lastFocusedBeforeModal = document.activeElement;
    $('confirmDialogTitle').textContent = title || 'Confirm Action';
    $('confirmDialogMessage').textContent = message || '';
    $('confirmOkBtn').textContent = confirmLabel || 'Confirm';

    return new Promise((resolve) => {
      pendingConfirmResolve = resolve;
      dialog.showModal();
      $('confirmCancelBtn').focus();
    });
  }

  function closeConfirmModal(confirmed) {
    const dialog = $('confirmDialog');
    if (dialog && dialog.open) dialog.close();
    const resolver = pendingConfirmResolve;
    pendingConfirmResolve = null;
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
      lastFocusedBeforeModal.focus();
    }
    lastFocusedBeforeModal = null;
    if (resolver) resolver(Boolean(confirmed));
  }

  if ($('confirmCancelBtn')) {
    $('confirmCancelBtn').addEventListener('click', () => closeConfirmModal(false));
  }
  if ($('confirmOkBtn')) {
    $('confirmOkBtn').addEventListener('click', () => closeConfirmModal(true));
  }
  if ($('confirmDialog')) {
    $('confirmDialog').addEventListener('cancel', (e) => {
      e.preventDefault();
      closeConfirmModal(false);
    });
    $('confirmDialog').addEventListener('click', (e) => {
      if (e.target === $('confirmDialog')) closeConfirmModal(false);
    });
  }

  function openAccountDialog() {
    const dialog = $('accountDialog');
    if (!dialog || typeof dialog.showModal !== 'function') return;
    lastFocusedBeforeModal = document.activeElement;
    $('accountUsernameLabel').textContent = currentUsername;
    $('currentPasswordInput').value = '';
    $('newPasswordInput').value = '';
    dialog.showModal();
    $('closeAccountDialogBtn').focus();
  }

  function closeAccountDialog() {
    const dialog = $('accountDialog');
    if (dialog && dialog.open) dialog.close();
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
      lastFocusedBeforeModal.focus();
    }
    lastFocusedBeforeModal = null;
  }

  if ($('accountBtn')) $('accountBtn').addEventListener('click', openAccountDialog);
  if ($('closeAccountDialogBtn')) $('closeAccountDialogBtn').addEventListener('click', closeAccountDialog);
  if ($('accountDialog')) {
    $('accountDialog').addEventListener('cancel', (e) => {
      e.preventDefault();
      closeAccountDialog();
    });
    $('accountDialog').addEventListener('click', (e) => {
      if (e.target === $('accountDialog')) closeAccountDialog();
    });
  }

  // ---------------------------------------------------------------------------
  // Authentic Japanese Speech Synthesis (ja-JP, iPhone Safari compatible)
  // ---------------------------------------------------------------------------
  let jaVoice = null;

  function pickJapaneseVoice() {
    if (!('speechSynthesis' in window)) return null;
    try {
      const voices = window.speechSynthesis.getVoices() || [];
      jaVoice =
        voices.find((v) => v.lang === 'ja-JP') ||
        voices.find((v) => v.lang && v.lang.toLowerCase().startsWith('ja')) ||
        null;
    } catch (_err) {
      jaVoice = null;
    }
    return jaVoice;
  }

  if ('speechSynthesis' in window) {
    pickJapaneseVoice();
    if (typeof window.speechSynthesis.onvoiceschanged !== 'undefined') {
      window.speechSynthesis.onvoiceschanged = pickJapaneseVoice;
    }
  }

  function speakJapanese(text, btnEl) {
    if (!text) return;
    if (!('speechSynthesis' in window)) {
      showBanner('Japanese speech synthesis is not supported in this browser.', 'error');
      return;
    }
    try {
      window.speechSynthesis.cancel();
      if (typeof window.speechSynthesis.resume === 'function') {
        window.speechSynthesis.resume();
      }
      const utter = new SpeechSynthesisUtterance(String(text));
      const voice = jaVoice || pickJapaneseVoice();
      utter.lang = 'ja-JP';
      if (voice) utter.voice = voice;
      utter.rate = 0.92;
      utter.pitch = 1.0;

      if (btnEl) {
        btnEl.classList.add('speaking');
        utter.onend = () => btnEl.classList.remove('speaking');
        utter.onerror = () => btnEl.classList.remove('speaking');
      }
      window.speechSynthesis.speak(utter);
    } catch (_err) {
      if (btnEl) btnEl.classList.remove('speaking');
      showBanner('Could not play Japanese audio.', 'error');
    }
  }

  // ---------------------------------------------------------------------------
  // Auth View & Session Bootstrap
  // ---------------------------------------------------------------------------
  function setAuthMode(mode) {
    authMode = mode === 'register' && allowRegistration ? 'register' : 'login';
    const isReg = authMode === 'register';
    $('authTabLogin').classList.toggle('is-active', !isReg);
    $('authTabLogin').setAttribute('aria-selected', String(!isReg));
    $('authTabRegister').classList.toggle('is-active', isReg);
    $('authTabRegister').setAttribute('aria-selected', String(isReg));
    $('authTitle').textContent = isReg ? 'Create your account' : 'Welcome back';
    $('authSubtitle').textContent = isReg
      ? 'Start with Your Lie in April Ep 1 and sync progress across all your devices.'
      : 'Sign in to sync your Japanese vocabulary decks across iPhone and desktop.';
    $('authSubmitBtn').textContent = isReg ? 'Create Account' : 'Sign In';
    $('authPassword').setAttribute(
      'autocomplete',
      isReg ? 'new-password' : 'current-password'
    );
    $('authPasswordHint').classList.toggle('hidden', !isReg);
  }

  function showAuthView() {
    $('authView').classList.remove('hidden');
    $('appViews').classList.add('hidden');
    $('bottomNavWrap').classList.add('hidden');
    $('syncPill').classList.add('hidden');
    $('streakPill').classList.add('hidden');
    $('accountBtn').classList.add('hidden');
    $('headerSubtitle').textContent = 'Sign in to sync';
    $('authModeTabs').classList.toggle('hidden', !allowRegistration);
    setAuthMode(authMode);
  }

  function showAppView() {
    $('authView').classList.add('hidden');
    $('appViews').classList.remove('hidden');
    $('bottomNavWrap').classList.remove('hidden');
    $('syncPill').classList.remove('hidden');
    $('streakPill').classList.remove('hidden');
    $('accountBtn').classList.remove('hidden');
    updateGeminiChip();
  }

  function updateGeminiChip() {
    const chip = $('geminiStatusChip');
    if (!chip) return;
    if (geminiConfigured) {
      chip.className = 'gemini-status-chip ready';
      chip.textContent = 'Server Gemini Proxy Ready';
    } else {
      chip.className = 'gemini-status-chip missing';
      chip.textContent = 'Set GEMINI_API_KEY on server to enable AI generation';
    }
  }

  async function loadServerState() {
    setSyncState('saving', 'Loading…');
    const data = await apiRequest('/api/state', { method: 'GET' });
    state = {
      episodes: Array.isArray(data.episodes) ? data.episodes : [],
      words: Array.isArray(data.words) ? data.words : [],
      streak: Number(data.streak || 1),
      lastStudyDate: data.lastStudyDate || null,
      totalReviews: Number(data.totalReviews || 0),
      activeEpisodeId: data.activeEpisodeId || null,
      activeDeckLabel: data.activeDeckLabel || null,
      activeIndex: Number(data.activeIndex || 0),
      theme: data.theme || 'system',
      sessions: Array.isArray(data.sessions) ? data.sessions : [],
    };
    geminiConfigured = Boolean(data.geminiConfigured);
    if (state.theme === 'dark' || state.theme === 'light') {
      applyTheme(state.theme);
    }

    // Restore last studied episode & card position across devices.
    const resumeEp =
      state.episodes.find((e) => e.episodeId === state.activeEpisodeId) ||
      state.episodes[0] ||
      null;
    if (resumeEp) {
      activeEpisodeId = resumeEp.episodeId;
      studyDeckName = `${resumeEp.anime} • Ep ${resumeEp.episode}`;
      studyQueueIds = state.words
        .filter((w) => w.episodeId === resumeEp.episodeId)
        .sort((a, b) => (a.order || 0) - (b.order || 0))
        .map((w) => w.id);
      studyIndex = Math.max(
        0,
        Math.min(state.activeIndex || 0, Math.max(0, studyQueueIds.length - 1))
      );
    } else {
      activeEpisodeId = null;
      studyDeckName = 'Study';
      studyQueueIds = [];
      studyIndex = 0;
    }

    isFlipped = false;
    setSyncState('synced', 'Synced');
    showAppView();
    switchTab(activeTab || 'study');
  }

  async function bootstrapSession() {
    try {
      const me = await apiRequest('/api/auth/me', { method: 'GET' });
      csrfToken = String(me.csrfToken || '');
      allowRegistration = me.allowRegistration !== false;
      if (me.authenticated) {
        isAuthenticated = true;
        currentUsername = String(me.username || '');
        geminiConfigured = Boolean(me.geminiConfigured);
        await loadServerState();
      } else {
        isAuthenticated = false;
        showAuthView();
      }
    } catch (err) {
      showAuthView();
      showBanner(err.message || 'Unable to connect to server.', 'error');
    }
  }

  $('authTabLogin').addEventListener('click', () => setAuthMode('login'));
  $('authTabRegister').addEventListener('click', () => setAuthMode('register'));

  $('authForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('authSubmitBtn');
    const username = $('authUsername').value.trim();
    const password = $('authPassword').value;
    btn.disabled = true;
    btn.textContent = authMode === 'register' ? 'Creating account…' : 'Signing in…';
    try {
      const endpoint =
        authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const data = await apiRequest(endpoint, {
        method: 'POST',
        body: { username, password },
      });
      $('authPassword').value = '';
      csrfToken = String(data.csrfToken || '');
      currentUsername = String(data.username || username);
      isAuthenticated = true;
      geminiConfigured = Boolean(data.geminiConfigured);
      await loadServerState();
      showBanner(
        authMode === 'register'
          ? 'Account created and starter deck synced!'
          : `Signed in as ${currentUsername}.`,
        'success'
      );
    } catch (err) {
      showBanner(err.message || 'Authentication failed.', 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = authMode === 'register' ? 'Create Account' : 'Sign In';
    }
  });

  $('changePasswordForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('changePasswordBtn');
    const currentPassword = $('currentPasswordInput').value;
    const newPassword = $('newPasswordInput').value;
    btn.disabled = true;
    btn.textContent = 'Updating…';
    try {
      const res = await apiRequest('/api/auth/change-password', {
        method: 'POST',
        body: { currentPassword, newPassword },
      });
      if (res.csrfToken) csrfToken = String(res.csrfToken);
      $('currentPasswordInput').value = '';
      $('newPasswordInput').value = '';
      closeAccountDialog();
      showBanner('Password updated. Other devices were signed out.', 'success');
    } catch (err) {
      showBanner(err.message || 'Could not update password.', 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Update Password';
    }
  });

  $('logoutBtn').addEventListener('click', async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST', body: {} });
    } catch (_err) {
      // Always clear local state and reload even if request fails.
    }
    isAuthenticated = false;
    currentUsername = '';
    csrfToken = '';
    state = {
      episodes: [],
      words: [],
      streak: 1,
      lastStudyDate: null,
      totalReviews: 0,
      activeEpisodeId: null,
      activeDeckLabel: null,
      activeIndex: 0,
      theme: 'system',
      sessions: [],
    };
    selectedWordIds.clear();
    studyQueueIds = [];
    window.location.replace('/');
  });

  // Theme Toggle (persisted to server when logged in)
  $('themeToggleBtn').addEventListener('click', async () => {
    const isDark = document.documentElement.classList.contains('dark');
    const nextTheme = isDark ? 'light' : 'dark';
    applyTheme(nextTheme);
    state.theme = nextTheme;
    if (isAuthenticated) {
      try {
        await apiRequest('/api/preferences', {
          method: 'POST',
          body: { theme: nextTheme },
        });
      } catch (_err) {
        // Local theme already applied; ignore silent sync failure.
      }
    }
  });

  // ---------------------------------------------------------------------------
  // Helpers & Tab Switching
  // ---------------------------------------------------------------------------
  function getWordById(id) {
    return state.words.find((w) => w.id === id) || null;
  }

  function schedulePositionSync() {
    if (!isAuthenticated) return;
    if (positionSaveTimer) clearTimeout(positionSaveTimer);
    positionSaveTimer = setTimeout(async () => {
      try {
        await apiRequest('/api/study/position', {
          method: 'POST',
          body: {
            episodeId: activeEpisodeId,
            deckLabel: studyDeckName,
            activeIndex: studyIndex,
          },
        });
      } catch (_err) {
        // Non-blocking resume sync.
      }
    }, 350);
  }

  function updateFlipUI() {
    const inner = $('flipCardInner');
    const container = $('card-container');
    if (inner) inner.classList.toggle('is-flipped', isFlipped);
    if (container) container.setAttribute('aria-pressed', String(isFlipped));
  }

  function setSwipePills(dx) {
    const prevPill = $('swipePillPrev');
    const nextPill = $('swipePillNext');
    const progress = Math.min(1, Math.abs(dx) / 80);
    if (prevPill) {
      prevPill.style.opacity = dx > 12 ? String(progress) : '0';
      prevPill.style.transform = `translateY(-50%) scale(${0.92 + progress * 0.08})`;
    }
    if (nextPill) {
      nextPill.style.opacity = dx < -12 ? String(progress) : '0';
      nextPill.style.transform = `translateY(-50%) scale(${0.92 + progress * 0.08})`;
    }
  }

  function switchTab(tabName) {
    activeTab = tabName;
    const titles = {
      study: 'Study Session',
      episodes: 'Episodes & Generator',
      master: 'Master Vocabulary',
      stats: 'Progress & Backup',
    };
    $('headerSubtitle').textContent = titles[tabName] || 'AnimeCards';

    ['study', 'episodes', 'master', 'stats'].forEach((t) => {
      const el = $(`view-${t}`);
      if (el) el.classList.toggle('hidden', t !== tabName);
    });

    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.getAttribute('data-tab') === tabName;
      btn.classList.toggle('is-active', active);
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    });

    if (tabName === 'study') renderStudyCard();
    if (tabName === 'episodes') renderEpisodes();
    if (tabName === 'master') renderMaster();
    if (tabName === 'stats') renderStats();
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
  });

  function launchStudyQueue(ids, label, episodeId) {
    studyQueueIds = Array.isArray(ids)
      ? ids.filter((id) => Boolean(getWordById(id)))
      : [];
    activeEpisodeId = episodeId || null;
    studyDeckName = label || 'Custom Study';
    studyIndex = 0;
    isFlipped = false;
    updateFlipUI();
    schedulePositionSync();
    switchTab('study');
  }

  function launchEpisode(episodeId) {
    const ep = state.episodes.find((e) => e.episodeId === episodeId);
    if (!ep) return;
    const ids = state.words
      .filter((w) => w.episodeId === episodeId)
      .sort((a, b) => (a.order || 0) - (b.order || 0))
      .map((w) => w.id);
    launchStudyQueue(ids, `${ep.anime} • Ep ${ep.episode}`, ep.episodeId);
  }

  // ---------------------------------------------------------------------------
  // Study Tab Rendering & Swipe/Flip Physics
  // ---------------------------------------------------------------------------
  function applyStatusBadge(el, status) {
    if (!el) return;
    const st = status || 'new';
    el.textContent = st;
    el.className = 'status-pill';
    if (st === 'mastered') el.classList.add('is-mastered');
    else if (st === 'learning') el.classList.add('is-learning');
  }

  function renderStudyCard() {
    const total = studyQueueIds.length;
    $('studyDeckName').textContent = studyDeckName;
    $('headerStreak').textContent = String(state.streak || 1);

    const stage = $('cardStage');
    const emptyEl = $('studyEmpty');
    const ratingBar = $('ratingBar');

    if (total === 0) {
      $('studyCounter').textContent = '0 / 0';
      $('studyProgressBar').style.width = '0%';
      stage.classList.add('hidden');
      ratingBar.classList.add('hidden');
      emptyEl.classList.remove('hidden');
      return;
    }

    emptyEl.classList.add('hidden');
    stage.classList.remove('hidden');
    ratingBar.classList.remove('hidden');

    if (studyIndex >= total) studyIndex = 0;
    if (studyIndex < 0) studyIndex = total - 1;

    const word = getWordById(studyQueueIds[studyIndex]);
    if (!word) return;

    $('studyCounter').textContent = `${studyIndex + 1} / ${total}`;
    $('studyProgressBar').style.width = `${Math.round(((studyIndex + 1) / total) * 100)}%`;

    $('frontScene').textContent = word.scene || `${word.anime} Ep ${word.episode}`;
    $('frontJa').textContent = word.ja || word.romaji || '';
    $('frontRomaji').textContent = word.romaji || '';
    $('frontPhonetic').textContent = word.phonetic ? `(${word.phonetic})` : '';
    $('frontMeaning').textContent = word.meaning || '';
    $('frontMnemonic').textContent = word.mnemonic || '';
    $('backExampleJa').textContent = word.exampleJa || word.exampleRomaji || '';
    $('backExampleRomaji').textContent = word.exampleRomaji || '';
    $('backExampleEn').textContent = word.exampleEn || '';
    $('backAudioNote').textContent =
      word.audioNote || 'Listen closely to the vowel length and pitch.';

    applyStatusBadge($('frontStatusBadge'), word.status);
    applyStatusBadge($('backStatusBadge'), word.status);
    updateFlipUI();
  }

  function animateCardTransition(dir, skipPositionSync) {
    if (isAnimating || studyQueueIds.length === 0) return;
    const card = $('card-container');
    if (!card) return;
    isAnimating = true;
    setSwipePills(0);

    const outX = dir > 0 ? -120 : 120;
    const outRot = dir > 0 ? -6 : 6;
    card.style.transition = 'transform 0.22s ease-out, opacity 0.22s ease-out';
    card.style.transform = `translateX(${outX}%) rotate(${outRot}deg)`;
    card.style.opacity = '0';

    setTimeout(() => {
      studyIndex =
        (studyIndex + dir + studyQueueIds.length) % studyQueueIds.length;
      isFlipped = false;
      renderStudyCard();
      if (!skipPositionSync) schedulePositionSync();

      const inX = dir > 0 ? 60 : -60;
      card.style.transition = 'none';
      card.style.transform = `translateX(${inX}%) rotate(${-outRot * 0.5}deg)`;
      card.style.opacity = '0';
      void card.offsetWidth;

      card.style.transition =
        'transform 0.26s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.26s ease-out';
      card.style.transform = 'translateX(0px) rotate(0deg)';
      card.style.opacity = '1';

      setTimeout(() => {
        isAnimating = false;
      }, 270);
    }, 210);
  }

  function bindAudioButton(btnId, getText) {
    const btn = $(btnId);
    if (!btn) return;
    btn.addEventListener('pointerdown', (e) => e.stopPropagation());
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const w = getWordById(studyQueueIds[studyIndex]);
      if (w) speakJapanese(getText(w), btn);
    });
  }

  bindAudioButton('playWordBtn', (w) => w.ja || w.romaji);
  bindAudioButton('playSentenceBtn', (w) => w.exampleJa || w.exampleRomaji);

  const cardContainer = $('card-container');
  if (cardContainer) {
    let pointerActive = false;
    let activePointerId = null;
    let startX = 0;
    let startY = 0;
    let currentDX = 0;

    cardContainer.addEventListener('pointerdown', (e) => {
      if (isAnimating || studyQueueIds.length === 0) return;
      if (e.target && (e.target.closest('.audio-btn') || e.target.closest('button'))) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;

      pointerActive = true;
      activePointerId = e.pointerId;
      startX = e.clientX;
      startY = e.clientY;
      currentDX = 0;
      cardContainer.style.transition = 'none';
      try {
        cardContainer.setPointerCapture(e.pointerId);
      } catch (_err) {
        // Ignore capture failures.
      }
    });

    cardContainer.addEventListener('pointermove', (e) => {
      if (!pointerActive || e.pointerId !== activePointerId) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      if (Math.abs(dy) > Math.abs(dx) * 1.6 && Math.abs(dx) < 12) return;
      currentDX = dx;
      cardContainer.style.transform = `translateX(${dx}px) rotate(${dx * 0.04}deg)`;
      setSwipePills(dx);
    });

    function finishPointer(e) {
      if (!pointerActive || (activePointerId !== null && e.pointerId !== activePointerId)) return;
      pointerActive = false;
      try {
        cardContainer.releasePointerCapture(e.pointerId);
      } catch (_err) {
        // Ignore capture release failures.
      }
      activePointerId = null;

      const absDX = Math.abs(currentDX);
      if (absDX >= 65) {
        animateCardTransition(currentDX < 0 ? 1 : -1, false);
      } else {
        cardContainer.style.transition =
          'transform 0.22s cubic-bezier(0.22, 1, 0.36, 1)';
        cardContainer.style.transform = 'translateX(0px) rotate(0deg)';
        setSwipePills(0);
        if (absDX < 12) {
          isFlipped = !isFlipped;
          updateFlipUI();
        }
      }
      currentDX = 0;
    }

    cardContainer.addEventListener('pointerup', finishPointer);
    cardContainer.addEventListener('pointercancel', () => {
      if (!pointerActive) return;
      pointerActive = false;
      activePointerId = null;
      currentDX = 0;
      cardContainer.style.transition =
        'transform 0.22s cubic-bezier(0.22, 1, 0.36, 1)';
      cardContainer.style.transform = 'translateX(0px) rotate(0deg)';
      setSwipePills(0);
    });
  }

  document.addEventListener('keydown', (e) => {
    if (!isAuthenticated || activeTab !== 'study') return;
    if ($('accountDialog').open || $('confirmDialog').open) return;
    const tag = (e.target && e.target.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA') return;
    if (e.key === 'ArrowRight') animateCardTransition(1, false);
    if (e.key === 'ArrowLeft') animateCardTransition(-1, false);
    if (e.key === ' ' || e.key === 'Enter') {
      if (e.target && e.target.tagName === 'BUTTON') return;
      e.preventDefault();
      if (studyQueueIds.length > 0 && !isAnimating) {
        isFlipped = !isFlipped;
        updateFlipUI();
      }
    }
  });

  // ---------------------------------------------------------------------------
  // SRS Rating (Optimistic UI + Immediate Server Persistence)
  // ---------------------------------------------------------------------------
  async function rateCurrentCard(rating) {
    const w = getWordById(studyQueueIds[studyIndex]);
    if (!w || isAnimating) return;

    const prevStatus = w.status;
    const prevReviews = w.reviewCount;
    const nextIdx = (studyIndex + 1) % studyQueueIds.length;

    // Optimistic update for snappy iPhone UX
    w.status =
      rating === 'again' ? 'new' : rating === 'good' ? 'learning' : 'mastered';
    w.reviewCount = (w.reviewCount || 0) + 1;

    animateCardTransition(1, true);
    setSyncState('saving', 'Saving…');

    try {
      const res = await apiRequest('/api/words/rate', {
        method: 'POST',
        body: {
          wordId: w.id,
          rating,
          deckName: studyDeckName,
          nextIndex: nextIdx,
        },
      });
      w.status = res.status;
      w.reviewCount = res.reviewCount;
      w.nextReview = res.nextReview;
      state.streak = res.streak;
      state.lastStudyDate = res.lastStudyDate;
      state.totalReviews = res.totalReviews;
      $('headerStreak').textContent = String(state.streak || 1);

      const today = res.lastStudyDate;
      const existing = state.sessions.find(
        (s) => s.date === today && s.deck === studyDeckName
      );
      if (existing) existing.count += 1;
      else state.sessions.unshift({ date: today, deck: studyDeckName, count: 1 });
      if (state.sessions.length > 20) state.sessions.pop();

      setSyncState('synced', 'Synced');
    } catch (err) {
      w.status = prevStatus;
      w.reviewCount = prevReviews;
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Failed to save review.', 'error');
    }
  }

  $('rateAgainBtn').addEventListener('click', () => rateCurrentCard('again'));
  $('rateGoodBtn').addEventListener('click', () => rateCurrentCard('good'));
  $('rateEasyBtn').addEventListener('click', () => rateCurrentCard('easy'));
  $('emptyGoEpisodesBtn').addEventListener('click', () => switchTab('episodes'));

  // ---------------------------------------------------------------------------
  // Episodes Generation, Mining & Subtitle Extraction (Server BFF)
  // ---------------------------------------------------------------------------
  function setGenerateProgress(visible, text, pct) {
    const wrap = $('generateProgressWrap');
    const label = $('generateProgressText');
    const pctEl = $('generateProgressPct');
    const bar = $('generateProgressBar');
    wrap.classList.toggle('hidden', !visible);
    if (text) label.textContent = text;
    const safePct = Math.max(0, Math.min(100, Math.round(pct || 0)));
    pctEl.textContent = `${safePct}%`;
    bar.style.width = `${safePct}%`;
  }

  async function generateEpisodeDeck(anime, episodeNum) {
    const btn = $('generateBtn');
    btn.disabled = true;
    btn.textContent = 'Generating…';
    setSyncState('saving', 'Generating…');

    const safeEp = Number(episodeNum) || 1;
    const stageLabels =
      generateDepth === 'deep' ? DEEP_STAGE_LABELS : STANDARD_STAGE_LABELS;
    const autoMine = Boolean($('autoMineToggle').checked);
    const totalSteps = stageLabels.length + (autoMine ? 1 : 0);

    let createdEp = null;
    let totalAdded = 0;
    let minedCount = 0;
    let failedChunks = 0;
    let lastErrorMessage = '';

    try {
      const createRes = await apiRequest('/api/episodes/create', {
        method: 'POST',
        body: { anime, episode: safeEp },
      });
      createdEp = createRes.episode;
      state.episodes.push(createdEp);
      renderEpisodes();

      for (let i = 0; i < stageLabels.length; i += 1) {
        setGenerateProgress(
          true,
          `Generating scene ${i + 1} of ${stageLabels.length}: ${stageLabels[i]}…`,
          (i / totalSteps) * 100
        );
        try {
          const stageRes = await apiRequest('/api/episodes/generate-stage', {
            method: 'POST',
            body: {
              episodeId: createdEp.episodeId,
              depth: generateDepth,
              stageIndex: i,
            },
          });
          if (Array.isArray(stageRes.words) && stageRes.words.length > 0) {
            state.words.push(...stageRes.words);
            totalAdded += stageRes.words.length;
            renderEpisodes();
          }
        } catch (stageErr) {
          failedChunks += 1;
          lastErrorMessage = stageErr.message || 'Stage generation failed.';
          // Abort early if Gemini key is missing or auth failed.
          if (
            lastErrorMessage.includes('GEMINI_API_KEY') ||
            lastErrorMessage.includes('session expired')
          ) {
            break;
          }
        }
      }

      if (totalAdded === 0) {
        await apiRequest('/api/episodes/delete', {
          method: 'POST',
          body: { episodeId: createdEp.episodeId },
        }).catch(() => {});
        state.episodes = state.episodes.filter(
          (e) => e.episodeId !== createdEp.episodeId
        );
        renderEpisodes();
        throw new Error(
          lastErrorMessage ||
            'Could not generate cards. Check server Gemini configuration.'
        );
      }

      if (autoMine) {
        setGenerateProgress(
          true,
          'Auto-mining missing words from example sentences…',
          (stageLabels.length / totalSteps) * 100
        );
        try {
          const mineRes = await apiRequest('/api/episodes/mine', {
            method: 'POST',
            body: { episodeId: createdEp.episodeId },
          });
          if (Array.isArray(mineRes.words) && mineRes.words.length > 0) {
            state.words.push(...mineRes.words);
            minedCount = mineRes.words.length;
            totalAdded += minedCount;
          }
        } catch (_mineErr) {
          // Keep base deck if optional mining pass fails.
        }
      }

      setGenerateProgress(true, `Finalizing ${totalAdded} unique cards…`, 100);
      renderEpisodes();
      setSyncState('synced', 'Synced');

      const extra = minedCount > 0 ? ` (+${minedCount} mined)` : '';
      if (failedChunks > 0) {
        showBanner(
          `Saved ${totalAdded} cards for ${anime} Ep ${safeEp}${extra} (${failedChunks} batch skipped).`,
          'info'
        );
      } else {
        showBanner(
          `Generated & synced ${totalAdded} cards for ${anime} Ep ${safeEp}${extra}!`,
          'success'
        );
      }
      launchEpisode(createdEp.episodeId);
    } catch (err) {
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Generation failed.', 'error');
    } finally {
      setGenerateProgress(false, '', 0);
      btn.disabled = false;
      btn.textContent = 'Generate Episode Deck';
    }
  }

  async function mineExistingEpisode(episodeId) {
    if (miningEpisodeIds.has(episodeId)) return;
    const ep = state.episodes.find((e) => e.episodeId === episodeId);
    if (!ep) return;
    miningEpisodeIds.add(episodeId);
    renderEpisodes();
    setSyncState('saving', 'Mining…');
    showBanner(
      `Mining missing words from ${ep.anime} Ep ${ep.episode} sentences…`,
      'info'
    );
    try {
      const res = await apiRequest('/api/episodes/mine', {
        method: 'POST',
        body: { episodeId },
      });
      if (Array.isArray(res.words) && res.words.length > 0) {
        state.words.push(...res.words);
        showBanner(
          `Added ${res.words.length} mined words to ${ep.anime} Ep ${ep.episode}!`,
          'success'
        );
      } else {
        showBanner('No new missing words found in the example sentences.', 'info');
      }
      setSyncState('synced', 'Synced');
    } catch (err) {
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Sentence mining failed.', 'error');
    } finally {
      miningEpisodeIds.delete(episodeId);
      renderEpisodes();
    }
  }

  async function extractFromSubtitle(anime, episodeNum, rawText, filename) {
    if (!rawText.trim()) {
      showBanner('Please upload or paste subtitle text first.', 'error');
      return;
    }
    const btn = $('extractSubBtn');
    btn.disabled = true;
    btn.textContent = 'Extracting…';
    setSyncState('saving', 'Extracting…');
    try {
      const res = await apiRequest('/api/episodes/extract-subtitles', {
        method: 'POST',
        body: {
          anime: anime || 'Imported Anime',
          episode: Number(episodeNum) || 1,
          text: rawText,
          filename: filename || '',
        },
      });
      state.episodes.push(res.episode);
      if (Array.isArray(res.words)) state.words.push(...res.words);
      $('subtitlePasteInput').value = '';
      uploadedSubtitleFilename = '';
      renderEpisodes();
      setSyncState('synced', 'Synced');
      showBanner(
        `Extracted & synced ${res.addedCount || 0} cards from subtitles!`,
        'success'
      );
      launchEpisode(res.episode.episodeId);
    } catch (err) {
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Subtitle extraction failed.', 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Extract Vocabulary Deck';
    }
  }

  async function deleteEpisode(episodeId) {
    const ep = state.episodes.find((e) => e.episodeId === episodeId);
    if (!ep) return;
    const ok = await openConfirmModal({
      title: 'Delete Episode?',
      message: `Remove "${ep.anime} • Episode ${ep.episode}" and all its cards from your synced library?`,
      confirmLabel: 'Delete',
    });
    if (!ok) return;

    setSyncState('saving', 'Deleting…');
    try {
      await apiRequest('/api/episodes/delete', {
        method: 'POST',
        body: { episodeId },
      });
      state.episodes = state.episodes.filter((e) => e.episodeId !== episodeId);
      const removedIds = new Set(
        state.words.filter((w) => w.episodeId === episodeId).map((w) => w.id)
      );
      state.words = state.words.filter((w) => w.episodeId !== episodeId);
      removedIds.forEach((wid) => selectedWordIds.delete(wid));
      studyQueueIds = studyQueueIds.filter((wid) => !removedIds.has(wid));
      if (activeEpisodeId === episodeId) activeEpisodeId = null;
      renderEpisodes();
      setSyncState('synced', 'Synced');
      showBanner('Episode deleted.', 'info');
    } catch (err) {
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Failed to delete episode.', 'error');
    }
  }

  // ---------------------------------------------------------------------------
  // Render Episodes (pure DOM element construction)
  // ---------------------------------------------------------------------------
  function renderEpisodes() {
    const list = $('episodesList');
    if (!list) return;
    const count = state.episodes.length;
    $('episodeCountLabel').textContent = `${count} episode${count === 1 ? '' : 's'}`;

    const fragment = document.createDocumentFragment();
    state.episodes.forEach((ep) => {
      const wordCount = state.words.filter((w) => w.episodeId === ep.episodeId).length;
      const isMining = miningEpisodeIds.has(ep.episodeId);

      const row = document.createElement('div');
      row.className = 'glass-panel episode-row';

      const info = document.createElement('div');
      info.className = 'episode-info';

      const title = document.createElement('h3');
      title.className = 'episode-title';
      title.textContent = ep.anime;

      const sub = document.createElement('p');
      sub.className = 'episode-sub';
      sub.textContent = `Episode ${ep.episode} · ${wordCount} cards`;

      info.appendChild(title);
      info.appendChild(sub);

      const actions = document.createElement('div');
      actions.className = 'episode-actions';

      const mineBtn = document.createElement('button');
      mineBtn.type = 'button';
      mineBtn.className = 'btn-chip-mine ios-press';
      mineBtn.disabled = isMining;
      mineBtn.textContent = isMining ? 'Mining…' : 'Mine';
      mineBtn.addEventListener('click', () => mineExistingEpisode(ep.episodeId));

      const studyBtn = document.createElement('button');
      studyBtn.type = 'button';
      studyBtn.className = 'btn-chip-study ios-press';
      studyBtn.textContent = 'Study';
      studyBtn.addEventListener('click', () => launchEpisode(ep.episodeId));

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn-chip-del ios-press';
      delBtn.setAttribute('aria-label', `Delete ${ep.anime} Episode ${ep.episode}`);
      delBtn.setAttribute('aria-haspopup', 'dialog');
      delBtn.appendChild(createSvgNode(TRASH_SVG));
      delBtn.addEventListener('click', () => deleteEpisode(ep.episodeId));

      actions.appendChild(mineBtn);
      actions.appendChild(studyBtn);
      actions.appendChild(delBtn);

      row.appendChild(info);
      row.appendChild(actions);
      fragment.appendChild(row);
    });

    list.replaceChildren(fragment);
  }

  // ---------------------------------------------------------------------------
  // Render Master Vocabulary (pure DOM element construction)
  // ---------------------------------------------------------------------------
  function getFilteredWords() {
    const q = ($('masterSearchInput').value || '').trim().toLowerCase();
    return state.words.filter((w) => {
      if (masterStatusFilter !== 'all' && (w.status || 'new') !== masterStatusFilter) {
        return false;
      }
      if (!q) return true;
      return `${w.ja} ${w.romaji} ${w.meaning} ${w.anime}`.toLowerCase().includes(q);
    });
  }

  function updateStickyBar() {
    const cnt = selectedWordIds.size;
    $('selectedCount').textContent = String(cnt);
    $('studySelectedBtn').textContent = `Study Selected (${cnt} cards)`;
    $('stickyStudyBar').classList.toggle('hidden', cnt === 0);
  }

  function renderMaster() {
    const wordsEl = $('masterWordsList');
    const epsEl = $('masterEpisodesList');

    if (masterMode === 'words') {
      wordsEl.classList.remove('hidden');
      epsEl.classList.add('hidden');

      const filtered = getFilteredWords();
      $('masterCountLabel').textContent = `${filtered.length} words`;

      const fragment = document.createDocumentFragment();
      filtered.forEach((w) => {
        const label = document.createElement('label');
        label.className = 'glass-panel master-row';

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'master-cb';
        cb.checked = selectedWordIds.has(w.id);
        cb.addEventListener('change', () => {
          if (cb.checked) selectedWordIds.add(w.id);
          else selectedWordIds.delete(w.id);
          updateStickyBar();
        });

        const body = document.createElement('div');
        body.className = 'master-word-body';

        const top = document.createElement('div');
        top.className = 'master-word-top';

        const jaSpan = document.createElement('span');
        jaSpan.className = 'master-ja';
        jaSpan.setAttribute('lang', 'ja');
        jaSpan.textContent = w.ja;

        const romSpan = document.createElement('span');
        romSpan.className = 'master-romaji';
        romSpan.textContent = w.romaji;

        top.appendChild(jaSpan);
        top.appendChild(romSpan);

        const meaning = document.createElement('p');
        meaning.className = 'master-meaning';
        meaning.textContent = `${w.meaning} · ${w.anime} Ep ${w.episode}`;

        body.appendChild(top);
        body.appendChild(meaning);

        const badge = document.createElement('span');
        applyStatusBadge(badge, w.status);

        label.appendChild(cb);
        label.appendChild(body);
        label.appendChild(badge);
        fragment.appendChild(label);
      });

      wordsEl.replaceChildren(fragment);
    } else {
      wordsEl.classList.add('hidden');
      epsEl.classList.remove('hidden');
      $('masterCountLabel').textContent = `${state.episodes.length} episodes`;

      const fragment = document.createDocumentFragment();
      state.episodes.forEach((ep) => {
        const epWords = state.words.filter((w) => w.episodeId === ep.episodeId);
        const allSelected =
          epWords.length > 0 && epWords.every((w) => selectedWordIds.has(w.id));

        const label = document.createElement('label');
        label.className = 'glass-panel master-row';

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'master-cb';
        cb.checked = allSelected;
        cb.addEventListener('change', () => {
          epWords.forEach((w) => {
            if (cb.checked) selectedWordIds.add(w.id);
            else selectedWordIds.delete(w.id);
          });
          updateStickyBar();
        });

        const body = document.createElement('div');
        body.className = 'master-word-body';

        const h3 = document.createElement('h3');
        h3.className = 'episode-title';
        h3.textContent = ep.anime;

        const sub = document.createElement('p');
        sub.className = 'episode-sub';
        sub.textContent = `Episode ${ep.episode} · ${epWords.length} cards`;

        body.appendChild(h3);
        body.appendChild(sub);

        label.appendChild(cb);
        label.appendChild(body);
        fragment.appendChild(label);
      });

      epsEl.replaceChildren(fragment);
    }

    updateStickyBar();
  }

  // ---------------------------------------------------------------------------
  // Render Stats (pure DOM element construction)
  // ---------------------------------------------------------------------------
  function renderStats() {
    const total = state.words.length;
    const mastered = state.words.filter((w) => w.status === 'mastered').length;
    const learning = state.words.filter((w) => w.status === 'learning').length;
    const newCount = Math.max(0, total - mastered - learning);

    $('statTotalWords').textContent = String(total);
    $('statMastered').textContent = String(mastered);
    $('statLearning').textContent = String(learning);
    $('statStreak').textContent = String(state.streak || 1);
    $('headerStreak').textContent = String(state.streak || 1);
    $('statTotalReviews').textContent = `${state.totalReviews || 0} reviews`;

    const pMastered = total ? Math.round((mastered / total) * 100) : 0;
    const pLearning = total ? Math.round((learning / total) * 100) : 0;
    const pNew = total ? Math.round((newCount / total) * 100) : 0;

    $('barMastered').style.width = `${pMastered}%`;
    $('barLearning').style.width = `${pLearning}%`;
    $('barNew').style.width = `${pNew}%`;
    $('barMasteredLabel').textContent = `${pMastered}% (${mastered})`;
    $('barLearningLabel').textContent = `${pLearning}% (${learning})`;
    $('barNewLabel').textContent = `${pNew}% (${newCount})`;

    const log = $('sessionHistoryList');
    if (!state.sessions || state.sessions.length === 0) {
      const p = document.createElement('p');
      p.className = 'muted-copy';
      p.textContent = 'Rate a card in Study to start logging sessions!';
      log.replaceChildren(p);
      return;
    }

    const fragment = document.createDocumentFragment();
    state.sessions.forEach((s) => {
      const row = document.createElement('div');
      row.className = 'session-row';

      const deckSpan = document.createElement('span');
      deckSpan.className = 'session-deck';
      deckSpan.textContent = s.deck;

      const metaSpan = document.createElement('span');
      metaSpan.className = 'session-meta';
      metaSpan.textContent = `${s.date} · ${s.count} rev`;

      row.appendChild(deckSpan);
      row.appendChild(metaSpan);
      fragment.appendChild(row);
    });
    log.replaceChildren(fragment);
  }

  // ---------------------------------------------------------------------------
  // UI Event Bindings
  // ---------------------------------------------------------------------------
  document.querySelectorAll('.depth-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      generateDepth = btn.getAttribute('data-depth') || 'standard';
      document.querySelectorAll('.depth-btn').forEach((b) => {
        const active = b.getAttribute('data-depth') === generateDepth;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      });
    });
  });

  $('generateForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const anime = $('animeInput').value.trim();
    const ep = $('episodeInput').value.trim() || '1';
    if (anime) generateEpisodeDeck(anime, ep);
  });

  $('subtitleFileInput').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      showBanner('Subtitle file exceeds 512 KB limit.', 'error');
      e.target.value = '';
      return;
    }
    uploadedSubtitleFilename = file.name || '';
    const reader = new FileReader();
    reader.onload = () => {
      $('subtitlePasteInput').value = String(reader.result || '');
      showBanner(`Loaded "${file.name}".`, 'info');
    };
    reader.readAsText(file);
  });

  $('extractSubBtn').addEventListener('click', () => {
    const anime = $('subAnimeInput').value.trim() || 'Imported Anime';
    const ep = $('subEpInput').value.trim() || '1';
    const text = $('subtitlePasteInput').value || '';
    extractFromSubtitle(anime, ep, text, uploadedSubtitleFilename);
  });

  $('masterModeWordsBtn').addEventListener('click', () => {
    masterMode = 'words';
    $('masterModeWordsBtn').classList.add('is-active');
    $('masterModeWordsBtn').setAttribute('aria-selected', 'true');
    $('masterModeEpisodesBtn').classList.remove('is-active');
    $('masterModeEpisodesBtn').setAttribute('aria-selected', 'false');
    renderMaster();
  });

  $('masterModeEpisodesBtn').addEventListener('click', () => {
    masterMode = 'episodes';
    $('masterModeEpisodesBtn').classList.add('is-active');
    $('masterModeEpisodesBtn').setAttribute('aria-selected', 'true');
    $('masterModeWordsBtn').classList.remove('is-active');
    $('masterModeWordsBtn').setAttribute('aria-selected', 'false');
    renderMaster();
  });

  $('masterSearchInput').addEventListener('input', renderMaster);

  document.querySelectorAll('.filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      masterStatusFilter = pill.getAttribute('data-status') || 'all';
      document.querySelectorAll('.filter-pill').forEach((p) => {
        const active = p.getAttribute('data-status') === masterStatusFilter;
        p.classList.toggle('is-active', active);
        p.setAttribute('aria-pressed', String(active));
      });
      renderMaster();
    });
  });

  $('selectAllBtn').addEventListener('click', () => {
    if (masterMode === 'words') {
      getFilteredWords().forEach((w) => selectedWordIds.add(w.id));
    } else {
      state.words.forEach((w) => selectedWordIds.add(w.id));
    }
    renderMaster();
  });

  $('clearSelectionBtn').addEventListener('click', () => {
    selectedWordIds.clear();
    renderMaster();
  });

  $('studySelectedBtn').addEventListener('click', () => {
    launchStudyQueue(
      Array.from(selectedWordIds),
      `Custom Subset (${selectedWordIds.size})`,
      null
    );
  });

  // Export Backup (triggers authenticated download from backend)
  $('exportJsonBtn').addEventListener('click', () => {
    window.location.assign('/api/backup/export');
  });

  // Import Backup (compatible with original single-file AnimeCards JSON)
  $('importJsonInput').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      showBanner('Backup file exceeds 5 MB limit.', 'error');
      e.target.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = async () => {
      setSyncState('saving', 'Importing…');
      try {
        const parsed = JSON.parse(String(reader.result || ''));
        const res = await apiRequest('/api/backup/import', {
          method: 'POST',
          body: { filename: file.name, data: parsed },
        });
        state = {
          episodes: res.episodes || [],
          words: res.words || [],
          streak: res.streak || 1,
          lastStudyDate: res.lastStudyDate || null,
          totalReviews: res.totalReviews || 0,
          activeEpisodeId: res.activeEpisodeId || null,
          activeDeckLabel: res.activeDeckLabel || null,
          activeIndex: res.activeIndex || 0,
          theme: res.theme || state.theme,
          sessions: res.sessions || [],
        };
        selectedWordIds.clear();
        if (state.episodes[0]) {
          launchEpisode(state.episodes[0].episodeId);
          switchTab('stats');
        } else {
          renderStats();
        }
        setSyncState('synced', 'Synced');
        const sum = res.importSummary || {};
        showBanner(
          `Imported ${sum.episodes || 0} episodes and ${sum.words || 0} words!`,
          'success'
        );
      } catch (err) {
        setSyncState('error', 'Sync Error');
        showBanner(err.message || 'Invalid JSON backup file.', 'error');
      } finally {
        e.target.value = '';
      }
    };
    reader.readAsText(file);
  });

  $('resetAllDataBtn').addEventListener('click', async () => {
    const ok = await openConfirmModal({
      title: 'Reset All Data?',
      message:
        'This will permanently delete all your synced episodes, custom cards, and review stats, and restore the starter deck.',
      confirmLabel: 'Reset Everything',
    });
    if (!ok) return;

    setSyncState('saving', 'Resetting…');
    try {
      const res = await apiRequest('/api/data/reset', {
        method: 'POST',
        body: {},
      });
      state = {
        episodes: res.episodes || [],
        words: res.words || [],
        streak: res.streak || 1,
        lastStudyDate: res.lastStudyDate || null,
        totalReviews: res.totalReviews || 0,
        activeEpisodeId: res.activeEpisodeId || null,
        activeDeckLabel: res.activeDeckLabel || null,
        activeIndex: res.activeIndex || 0,
        theme: res.theme || state.theme,
        sessions: res.sessions || [],
      };
      selectedWordIds.clear();
      setSyncState('synced', 'Synced');
      if (state.episodes[0]) launchEpisode(state.episodes[0].episodeId);
      showBanner('All cloud data reset to the starter deck.', 'info');
    } catch (err) {
      setSyncState('error', 'Sync Error');
      showBanner(err.message || 'Reset failed.', 'error');
    }
  });

  // Register PWA Service Worker
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
  }

  // Start
  bootstrapSession();
});
