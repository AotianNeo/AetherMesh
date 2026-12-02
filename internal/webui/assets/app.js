(function () {
  'use strict';

  const API = window.AetherAPI;
  const TOPO_SELF_KEY = '__self__';

  let state = {
    profile: API ? API.getProfile() : 'desktop',
    caps: {},
    connected: false,
    nodeId: '',
    displayName: '',
    virtualIp: '',
    accountId: '',
    hasAccount: false,
    hasMnemonic: false,
    statusText: '',
    peers: [],
    chat: [],
    contacts: [],
    vpn: null,
    bootstrapAddrs: [],
    service: null,
    tun: null,
    tunActive: false,
    tunIface: '',
    agentActive: false,
    agentListen: '127.0.0.1:10808',
    agentExit: '',
    backendUpgradeNeeded: false,
    backendBuildHash: '',
    runningAsRoot: false,
    visionTCPSupported: false,
    visionTCPHint: '',
    termux: null,
    config: null,
    raw: {}
  };

  let currentTab = 'overview';
  let lastChatSettingsTab = 'chat';
  let selectedNode = '';
  let topoSelectedId = '';
  let topoViewMode = 'split';
  let activeChatTarget = '';
  let inMobileChatRoom = false;
  let activeToolTarget = '';

  let settingsLoaded = false;
  let bootstrapSynced = false;
  let profileNameSynced = false;
  let cachedMnemonic = '';
  let pendingCreated = { account_id: '', mnemonic: '' };
  let previewTimer = null;
  let rootPromptAutoChecked = false;
  let termCachedStatus = null;
  let termSessions = [];
  let termActivePtyId = '';
  let lastChatLen = -1;
  let lastChatTargetRendered = '';

  let topoCtrl = null;
  let termCtrl = null;
  let desktopCtrl = null;
  let themeMode = safeLocalGet('aether_theme_mode', 'auto');
  let uiLang = safeLocalGet('aether_lang', 'zh');
  if (themeMode !== 'auto' && themeMode !== 'light' && themeMode !== 'dark') themeMode = 'auto';
  if (uiLang !== 'zh' && uiLang !== 'en') uiLang = 'zh';
  let brandAnimRaf = 0;
  let toastTimer = null;
  let refreshInFlight = false;

  const $ = id => document.getElementById(id);

  function safeLocalGet(key, fallback) {
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        const v = localStorage.getItem(key);
        return v === null ? fallback : v;
      }
    } catch (_) {}
    return fallback;
  }

  function safeLocalSet(key, val) {
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        localStorage.setItem(key, String(val));
      }
    } catch (_) {}
  }

  const UI_I18N = {
    zh: {
      nav_overview: '总览与隧道',
      nav_topology: '设备与拓扑',
      nav_console: '终端与命令',
      nav_desktop: '远程桌面',
      nav_chat: '端到端聊天',
      nav_settings: '账号与设置',
      mob_overview: '总览/VPN',
      mob_topology: '设备与拓扑',
      mob_console: '终端与命令',
      mob_chat_settings: '消息与设置',
      title_overview_vpn: '系统 VPN 隧道',
      sub_terminal: '交互终端',
      sub_desktop: '远程桌面',
      sub_chat: '加密消息',
      sub_settings: '账号与设置',
      lbl_target: '目标',
      btn_start_control: '开始控制',
      btn_view_only: '只看模式',
      btn_file_transfer: '文件传输',
      btn_fullscreen: '全屏',
      pref_title: '外观主题与界面语言',
      pref_theme: '外观模式',
      pref_lang: '界面语言',
      theme_auto: '跟随系统',
      theme_light: '浅色',
      theme_dark: '深色',
      theme_btn_auto: '◐ 自动',
      theme_btn_light: '☀ 浅色',
      theme_btn_dark: '☾ 深色',
      lang_btn: '中',
      act_desktop: '远程桌面',
      act_view_only: '只看模式',
      act_files: '文件传输',
      act_term: '终端',
      act_more: '更多',
      owner_self: '自有设备',
      owner_friend: '好友'
    },
    en: {
      nav_overview: 'Overview & Tunnel',
      nav_topology: 'Devices & Mesh',
      nav_console: 'Terminal & Exec',
      nav_desktop: 'Remote Desktop',
      nav_chat: 'Encrypted Chat',
      nav_settings: 'Account & Settings',
      mob_overview: 'Overview/VPN',
      mob_topology: 'Devices',
      mob_console: 'Terminal',
      mob_chat_settings: 'Chat & Settings',
      title_overview_vpn: 'System VPN Tunnel',
      sub_terminal: 'Terminal',
      sub_desktop: 'Remote Desktop',
      sub_chat: 'Encrypted Chat',
      sub_settings: 'Settings',
      lbl_target: 'Target',
      btn_start_control: 'Control Now',
      btn_view_only: 'View Only',
      btn_file_transfer: 'Files',
      btn_fullscreen: 'Fullscreen',
      pref_title: 'Appearance & Language',
      pref_theme: 'Theme Mode',
      pref_lang: 'Language',
      theme_auto: 'System',
      theme_light: 'Light',
      theme_dark: 'Dark',
      theme_btn_auto: '◐ Auto',
      theme_btn_light: '☀ Light',
      theme_btn_dark: '☾ Dark',
      lang_btn: 'EN',
      act_desktop: 'Desktop',
      act_view_only: 'View Only',
      act_files: 'Files',
      act_term: 'Terminal',
      act_more: 'More',
      owner_self: 'My Device',
      owner_friend: 'Contact'
    }
  };

  function tr(key) {
    const dict = UI_I18N[uiLang] || UI_I18N.zh;
    return dict[key] || UI_I18N.zh[key] || key;
  }

  function canRemoteDesktop() {
    return Boolean((state.caps && state.caps.remote_desktop) || state.profile === 'mobile' || state.profile === 'desktop');
  }

  function canFileTransfer() {
    return Boolean((state.caps && state.caps.file_transfer) || canRemoteDesktop());
  }

  function resolveEffectiveTheme(mode, profile) {
    if (mode === 'light' || mode === 'dark') return mode;
    let sysDark = false;
    let sysLight = false;
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        sysDark = Boolean(window.matchMedia('(prefers-color-scheme: dark)').matches);
        sysLight = Boolean(window.matchMedia('(prefers-color-scheme: light)').matches);
      } catch (_) {}
    }
    if (profile === 'mobile') {
      return sysLight ? 'light' : 'dark';
    }
    return sysDark ? 'dark' : 'light';
  }

  function applyTheme(nextMode, persist) {
    if (nextMode === 'auto' || nextMode === 'light' || nextMode === 'dark') {
      themeMode = nextMode;
      if (persist) safeLocalSet('aether_theme_mode', themeMode);
    }
    const profile = state.profile || 'desktop';
    const effective = resolveEffectiveTheme(themeMode, profile);
    document.documentElement.dataset.theme = effective;

    document.querySelectorAll('#themeModeGroup [data-theme-opt]').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-theme-opt') === themeMode);
    });
    const topBtn = $('topbarThemeBtn');
    if (topBtn) {
      topBtn.textContent = tr('theme_btn_' + themeMode);
    }
    if (topoCtrl && typeof topoCtrl.update === 'function') {
      topoCtrl.update(state);
    }
  }

  function applyLanguage(nextLang, persist) {
    if (nextLang === 'zh' || nextLang === 'en') {
      uiLang = nextLang;
      if (persist) safeLocalSet('aether_lang', uiLang);
    }
    document.documentElement.lang = uiLang === 'en' ? 'en' : 'zh-CN';
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = tr(k);
    });
    if ($('themeOptAuto')) $('themeOptAuto').textContent = tr('theme_auto');
    if ($('themeOptLight')) $('themeOptLight').textContent = tr('theme_light');
    if ($('themeOptDark')) $('themeOptDark').textContent = tr('theme_dark');
    if ($('topbarThemeBtn')) $('topbarThemeBtn').textContent = tr('theme_btn_' + themeMode);
    if ($('topbarLangBtn')) $('topbarLangBtn').textContent = tr('lang_btn');
    document.querySelectorAll('#langModeGroup [data-lang-opt]').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-lang-opt') === uiLang);
    });
    if (desktopCtrl && typeof desktopCtrl.setLang === 'function') {
      desktopCtrl.setLang(uiLang);
    }
    updateNavIndicators();
  }

  function errMsg(err) {
    if (!err) return '未知错误';
    if (typeof err === 'string') return err;
    return err.message || String(err);
  }

  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = String(msg || '');
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2500);
  }

  async function copyText(text) {
    const str = String(text || '');
    if (!str) return toast('无可复制内容');
    try {
      if (API && typeof API.nativeCopyText === 'function') {
        const ok = await API.nativeCopyText(str);
        if (ok) return toast('已复制：' + (str.length > 36 ? str.slice(0, 36) + '…' : str));
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
        return toast('已复制：' + (str.length > 36 ? str.slice(0, 36) + '…' : str));
      }
    } catch (_) {}
    toast('复制失败');
  }

  function formatBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + ' MB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function makePill(cls, text, title) {
    const span = document.createElement('span');
    span.className = 'pill ' + cls;
    span.textContent = text;
    if (title) span.title = title;
    return span;
  }

  function formatPeerTransport(p) {
    const raw = String((p && p.transport) || '').toLowerCase();
    if (raw === 'visiontcp') {
      return { label: p && p.direct ? 'VisionTCP' : '首跳 VisionTCP', short: 'VisionTCP', cls: 'pill-green' };
    }
    if (raw === 'tcp') {
      return { label: p && p.direct ? 'Real TCP' : '首跳 Real TCP', short: 'Real TCP', cls: 'pill-blue' };
    }
    if (raw === 'webrtc') {
      return { label: p && p.direct ? 'WebRTC' : '首跳 WebRTC', short: 'WebRTC', cls: 'pill-amber' };
    }
    if (raw) {
      return { label: raw.toUpperCase(), short: raw.toUpperCase(), cls: 'pill-muted' };
    }
    return { label: p && p.direct ? '直连' : '等待发现', short: '', cls: 'pill-muted' };
  }

  function formatHopText(p) {
    if (!p) return '';
    if (p.direct) return p.lan ? '局域网直连' : '直连 1跳';
    if (p.hops > 0) return '中继 ' + Number(p.hops) + '跳';
    return '等待打洞';
  }

  function clearNode(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function renderMnemonicPills(containerEl, phrase) {
    if (!containerEl) return;
    clearNode(containerEl);
    const words = String(phrase || '').trim().split(/\s+/).filter(Boolean);
    words.forEach((word, i) => {
      const pill = document.createElement('div');
      pill.className = 'mnemonic-pill';
      const idx = document.createElement('span');
      idx.className = 'mnemonic-idx';
      idx.textContent = (i + 1) + '.';
      const val = document.createElement('span');
      val.className = 'mnemonic-word';
      val.textContent = word;
      pill.appendChild(idx);
      pill.appendChild(val);
      containerEl.appendChild(pill);
    });
  }

  function renderIdenticon(containerEl, hexId) {
    if (!containerEl) return;
    clearNode(containerEl);
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '68');
    svg.setAttribute('height', '68');
    svg.setAttribute('viewBox', '0 0 80 80');
    const accentCol = state.profile === 'mobile' ? '#00F782' : '#2563EB';
    const bgCol = state.profile === 'mobile' ? '#12141a' : '#0f172a';
    const bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('width', '80');
    bg.setAttribute('height', '80');
    bg.setAttribute('rx', '22');
    bg.setAttribute('fill', bgCol);
    bg.setAttribute('stroke', accentCol);
    bg.setAttribute('stroke-opacity', '0.45');
    bg.setAttribute('stroke-width', '1.5');
    svg.appendChild(bg);

    const s = String(hexId || '0500000000000000').slice(2);
    for (let r = 0; r < 5; r++) {
      for (let c = 0; c < 3; c++) {
        const idx = (r * 3 + c) * 2;
        const val = parseInt(s.slice(idx, idx + 2) || '00', 16);
        if (val % 2 === 1) {
          const x1 = 10 + c * 12;
          const x2 = 10 + (4 - c) * 12;
          const y = 10 + r * 12;
          const rect1 = document.createElementNS(ns, 'rect');
          rect1.setAttribute('x', String(x1));
          rect1.setAttribute('y', String(y));
          rect1.setAttribute('width', '10');
          rect1.setAttribute('height', '10');
          rect1.setAttribute('rx', '2.5');
          rect1.setAttribute('fill', accentCol);
          svg.appendChild(rect1);
          if (x2 !== x1) {
            const rect2 = document.createElementNS(ns, 'rect');
            rect2.setAttribute('x', String(x2));
            rect2.setAttribute('y', String(y));
            rect2.setAttribute('width', '10');
            rect2.setAttribute('height', '10');
            rect2.setAttribute('rx', '2.5');
            rect2.setAttribute('fill', accentCol);
            svg.appendChild(rect2);
          }
        }
      }
    }
    containerEl.appendChild(svg);
  }

  /* ==================== Navigation & Layout ==================== */
  function applyCapabilities() {
    const profile = state.profile || 'desktop';
    const caps = state.caps || {};
    document.body.dataset.profile = profile;
    applyTheme(themeMode, false);

    document.querySelectorAll('[data-cap]').forEach(el => {
      const cap = el.getAttribute('data-cap');
      let allowed = Boolean(caps[cap]);
      if (cap === 'remote_desktop') allowed = canRemoteDesktop();
      else if (cap === 'file_transfer') allowed = canFileTransfer();
      el.classList.toggle('cap-hidden', !allowed);
    });

    const mobileToolsCard = $('mobileSettingsToolsCard');
    if (mobileToolsCard) {
      mobileToolsCard.classList.toggle('cap-hidden', !(caps.bootstrap_seeds || caps.termux_wizard));
    }

    if (currentTab === 'desktop' && !canRemoteDesktop()) {
      switchTab('overview');
    }
    if (currentTab === 'chat' && !caps.chat) {
      switchTab('settings');
    }
  }

  function updateNavIndicators() {
    const mobileTabMap = {
      overview: 'overview',
      topology: 'topology',
      console: 'console',
      desktop: 'console',
      chat: 'chat-settings',
      settings: 'chat-settings'
    };
    const activeMob = mobileTabMap[currentTab] || 'overview';

    document.querySelectorAll('#sidebarNav .nav-btn').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === currentTab);
    });
    document.querySelectorAll('#bottomNav .bottom-nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-mobile-tab') === activeMob);
    });

    const titleMap = {
      overview: state.caps.mobile_vpn ? tr('title_overview_vpn') : tr('nav_overview'),
      topology: tr('nav_topology'),
      console: tr('nav_console'),
      desktop: tr('nav_desktop'),
      chat: tr('nav_chat'),
      settings: tr('nav_settings')
    };
    const mTitle = $('topbarMobileTitle');
    if (mTitle) mTitle.textContent = titleMap[currentTab] || 'AetherMesh';
  }

  function switchTab(name) {
    if (!name) return;
    if (name === 'desktop' && !canRemoteDesktop()) name = 'overview';
    if (name === 'chat' || name === 'settings') {
      lastChatSettingsTab = name;
    }
    currentTab = name;

    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    const view = $('view-' + name);
    if (view) view.classList.add('active');
    updateNavIndicators();

    if (name === 'topology') {
      ensureTopology();
      requestAnimationFrame(() => {
        if (topoCtrl) {
          topoCtrl.update(state);
          topoCtrl.resize();
        }
        renderTopologyDetail();
      });
    }

    if (name === 'console') {
      ensureTerminal();
      setTimeout(() => {
        if (termCtrl) {
          termCtrl.setProfile(state.profile, state.caps);
          termCtrl.fit();
          syncAndAutoAttach(selectedNode);
        }
      }, 30);
    }

    if (name === 'desktop') {
      syncDesktopHub();
    }

    if (name === 'chat') {
      if (state.profile === 'mobile' && !activeChatTarget) {
        inMobileChatRoom = false;
      }
      renderChatSection();
    }
  }

  function openOnboardScreen(id) {
    document.querySelectorAll('#onboardingLayer .onboard-screen').forEach(s => s.classList.remove('active'));
    const el = $(id);
    if (el) el.classList.add('active');
  }

  function openModal(id) {
    const el = $(id);
    if (el) el.classList.add('open');
  }

  function closeModal(id) {
    const el = $(id);
    if (el) el.classList.remove('open');
  }

  /* ==================== Onboarding Flows ==================== */
  async function startCreateAccount() {
    openOnboardScreen('onboard-create');
    await regeneratePendingAccount();
  }

  async function regeneratePendingAccount() {
    const box = $('newAccountIdBox');
    if (box) box.textContent = '正在生成 128 位高熵密钥...';
    const name = ($('createDisplayName') && $('createDisplayName').value || '').trim() || 'AetherPhone';
    try {
      const r = await API.createAccount(name, { connect: false });
      pendingCreated = {
        account_id: r.account_id || '',
        mnemonic: r.mnemonic || ''
      };
      if (box) box.textContent = pendingCreated.account_id || '—';
      renderMnemonicPills($('newMnemonicGrid'), pendingCreated.mnemonic);
    } catch (err) {
      toast('生成失败：' + errMsg(err));
    }
  }

  async function finishCreateAccount() {
    if (!pendingCreated.mnemonic) return toast('请先生成账号 ID');
    const name = ($('createDisplayName') && $('createDisplayName').value || '').trim() || 'AetherPhone';
    const btn = $('btnConfirmCreate');
    if (btn) btn.disabled = true;
    try {
      await API.createAccount(name, pendingCreated.mnemonic);
      toast('账号 ID 已激活并上线');
      await refreshState();
    } catch (err) {
      toast('激活失败：' + errMsg(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function onImportPhraseInput() {
    const raw = ($('importPhraseInput') && $('importPhraseInput').value) || '';
    const words = raw.replace(/[,，;\n\r\t]+/g, ' ').trim().split(/\s+/).filter(Boolean);
    const targetLen = words.length > 12 ? 24 : 12;
    const okLen = words.length === 12 || words.length === 24;
    const badge = $('importWordCount');
    if (badge) {
      badge.textContent = words.length + ' / ' + targetLen + ' 词';
      badge.className = 'pill ' + (okLen ? 'pill-green' : 'pill-muted');
    }

    clearTimeout(previewTimer);
    const prevBox = $('importPreviewBox');
    const errEl = $('importErrorText');
    if (!okLen) {
      if (prevBox) prevBox.classList.add('is-hidden');
      if (errEl) errEl.classList.add('is-hidden');
      return;
    }

    previewTimer = setTimeout(async () => {
      try {
        const r = await API.previewMnemonic(words.join(' '));
        if (r && r.valid) {
          if ($('importPreviewId')) $('importPreviewId').textContent = r.account_id || '';
          if (prevBox) prevBox.classList.remove('is-hidden');
          if (errEl) errEl.classList.add('is-hidden');
        } else {
          if (prevBox) prevBox.classList.add('is-hidden');
          if (errEl) {
            errEl.textContent = (r && r.error) || '助记词校验失败';
            errEl.classList.remove('is-hidden');
          }
        }
      } catch (err) {
        if (prevBox) prevBox.classList.add('is-hidden');
        if (errEl) {
          errEl.textContent = errMsg(err);
          errEl.classList.remove('is-hidden');
        }
      }
    }, 150);
  }

  async function submitOnboardImport() {
    const raw = (($('importPhraseInput') && $('importPhraseInput').value) || '').trim();
    const name = (($('importDisplayName') && $('importDisplayName').value) || '').trim() || 'AetherPhone';
    const errEl = $('importErrorText');
    const btn = $('btnConfirmImport');
    if (btn) btn.disabled = true;
    try {
      const r = await API.importAccount(name, raw);
      toast('已还原账号 ID：' + String(r.account_id || '').slice(0, 10) + '...');
      if ($('importPhraseInput')) $('importPhraseInput').value = '';
      if ($('importPreviewBox')) $('importPreviewBox').classList.add('is-hidden');
      if (errEl) errEl.classList.add('is-hidden');
      await refreshState();
    } catch (err) {
      if (errEl) {
        errEl.textContent = errMsg(err);
        errEl.classList.remove('is-hidden');
      }
      toast('助记词校验失败');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* ==================== Account & Settings Actions ==================== */
  function showMnemonicWords(phrase) {
    cachedMnemonic = String(phrase || '').trim();
    renderMnemonicPills($('mnemonicWordGrid'), cachedMnemonic);
    renderMnemonicPills($('overviewMnemonicGrid'), cachedMnemonic);
    const txtEl = $('mnemonicWordsText');
    if (txtEl) txtEl.textContent = cachedMnemonic;
  }

  function hideMnemonicPanels() {
    if ($('mnemonicBackupBox')) $('mnemonicBackupBox').classList.add('is-hidden');
    if ($('overviewMnemonicPanel')) $('overviewMnemonicPanel').classList.add('is-hidden');
    if ($('revealMnemonicBtn')) $('revealMnemonicBtn').textContent = '查看本机助记词';
    if ($('overviewMnemonicBtn')) $('overviewMnemonicBtn').textContent = '查看本机助记词';
  }

  async function toggleSettingsMnemonic() {
    const box = $('mnemonicBackupBox');
    const btn = $('revealMnemonicBtn');
    if (box && !box.classList.contains('is-hidden')) {
      box.classList.add('is-hidden');
      if (btn) btn.textContent = '查看本机助记词';
      return;
    }
    try {
      const r = await API.fetchMnemonic();
      if (r.account_id && $('sessionIdBox') && !$('sessionIdBox').value) {
        $('sessionIdBox').value = r.account_id;
      }
      showMnemonicWords(r.mnemonic || '');
      if (box) box.classList.remove('is-hidden');
      if (btn) btn.textContent = '隐藏本机助记词';
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function toggleOverviewMnemonic() {
    const panel = $('overviewMnemonicPanel');
    const btn = $('overviewMnemonicBtn');
    if (panel && !panel.classList.contains('is-hidden')) {
      panel.classList.add('is-hidden');
      if (btn) btn.textContent = '查看本机助记词';
      return;
    }
    try {
      const r = await API.fetchMnemonic();
      showMnemonicWords(r.mnemonic || '');
      if (panel) panel.classList.remove('is-hidden');
      if (btn) btn.textContent = '隐藏本机助记词';
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function createNewAccountFromSettings() {
    if (!confirm('新建账号 ID 将生成全新 12 词助记词并切换当前网络身份，确认继续？')) return;
    const name = ($('cfgName') && $('cfgName').value) || ($('profileNameInput') && $('profileNameInput').value) || state.displayName || '';
    try {
      const r = await API.createAccount(String(name).trim());
      if ($('sessionIdBox')) $('sessionIdBox').value = r.account_id || '';
      showMnemonicWords(r.mnemonic || '');
      if ($('mnemonicBackupBox')) $('mnemonicBackupBox').classList.remove('is-hidden');
      settingsLoaded = false;
      toast('已生成新账号 ID，请务必备份 12 词助记词');
      await refreshState();
    } catch (err) {
      toast('新建 ID 失败：' + errMsg(err));
    }
  }

  async function submitSettingsImport() {
    const raw = ($('importMnemonicInput') && $('importMnemonicInput').value || '').trim();
    if (!raw) return toast('请输入 12 词助记词或私钥');
    const name = (($('cfgName') && $('cfgName').value) || ($('profileNameInput') && $('profileNameInput').value) || state.displayName || '').trim();
    try {
      const r = await API.importAccount(name, raw);
      if ($('sessionIdBox') && r && r.account_id) $('sessionIdBox').value = r.account_id;
      if ($('mnemonicImportBox')) $('mnemonicImportBox').classList.add('is-hidden');
      if ($('importMnemonicInput')) $('importMnemonicInput').value = '';
      hideMnemonicPanels();
      cachedMnemonic = '';
      settingsLoaded = false;
      toast('导入成功，身份已切换');
      await refreshState();
    } catch (err) {
      toast('导入失败：' + errMsg(err));
    }
  }

  async function saveProfileDisplayName() {
    const name = ($('profileNameInput') && $('profileNameInput').value || '').trim();
    if (!name) return toast('昵称不能为空');
    try {
      await API.updateProfile(name);
      toast('设备名称已更新');
      await refreshState();
    } catch (err) {
      toast('保存失败：' + errMsg(err));
    }
  }

  async function handleLogoutAccount() {
    if (!confirm('确认清除本机账号 ID？若未备份 12 词助记词将无法找回！')) return;
    try {
      await API.logoutAccount();
      cachedMnemonic = '';
      hideMnemonicPanels();
      activeChatTarget = '';
      inMobileChatRoom = false;
      selectedNode = '';
      await refreshState();
      if (state.caps.account_onboarding) {
        openOnboardScreen('onboard-welcome');
      }
      toast('已清除本机账号');
    } catch (err) {
      toast('退出失败：' + errMsg(err));
    }
  }

  /* ==================== Desktop Connection, TUN, Agent, Service, Dock ==================== */
  async function toggleConnect() {
    if (state.connected) {
      try {
        await API.disconnect();
        toast('已断开 Mesh 连接');
        await refreshState();
      } catch (err) {
        toast('断开失败：' + errMsg(err));
      }
    } else {
      await saveAndReconnect();
    }
  }

  async function saveAndReconnect() {
    const cfg = {
      user_key: ($('cfgKey') && $('cfgKey').value || '').trim(),
      node_name: ($('cfgName') && $('cfgName').value || '').trim(),
      trust_raw: ($('cfgTrust') && $('cfgTrust').value || '').trim(),
      signal_urls: ($('cfgSignals') && $('cfgSignals').value || '').trim(),
      agent_listen: ($('cfgAgentListen') && $('cfgAgentListen').value || '').trim() || '127.0.0.1:10808',
      agent_exit: state.agentExit || (state.config && state.config.agent_exit) || '',
      disable_lan: !!($('cfgDisableLAN') && $('cfgDisableLAN').checked),
      hide_relay: !!($('cfgHideRelay') && $('cfgHideRelay').checked),
      guard_peers: (state.config && Array.isArray(state.config.guard_peers)) ? state.config.guard_peers : undefined
    };
    try {
      await API.connect(cfg);
      toast('正在连接去中心化 Mesh...');
      setTimeout(refreshState, 800);
    } catch (err) {
      toast('连接失败：' + errMsg(err));
    }
  }

  async function setDesktopExit(exitNode) {
    if (!state.connected) return toast('请先连接 Mesh');
    const listen = ($('cfgAgentListen') && $('cfgAgentListen').value || '').trim() || state.agentListen || '127.0.0.1:10808';
    try {
      await API.updateAgent({ action: 'switch', listen, exit: exitNode });
      toast('已切换Agent出口：' + (exitNode || '直连无出口'));
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function toggleTUNQuick() {
    if (!state.connected) return toast('请先连接 Mesh');
    try {
      const r = await API.toggleDesktopTun(!state.tunActive);
      toast(state.tunActive
        ? '已关闭虚拟网卡'
        : ('虚拟网卡已上线：' + (r.virtual_ip || '10.24.x.y') + (r.tun_iface ? ' (' + r.tun_iface + ')' : '')));
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function toggleAgentQuick() {
    try {
      if (state.agentActive) {
        await API.updateAgent({ action: 'stop' });
        toast('已停止本地智能Agent');
      } else {
        await API.updateAgent({
          action: 'start',
          listen: state.agentListen || '127.0.0.1:10808',
          exit: state.agentExit || ''
        });
        toast('智能Agent已开启');
      }
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  function copySudoVisionTCP() {
    const isMac = navigator.platform && navigator.platform.indexOf('Mac') >= 0;
    const cmd = 'sudo ' + (isMac ? '/Applications/AetherMesh.app/Contents/MacOS/aethermesh-gui' : 'aethermesh-gui');
    copyText(cmd);
  }

  async function installDaemonService() {
    const btn = $('installDaemonBtn');
    const sbtn = $('installDaemonSettingsBtn');
    const setBtns = (disabled, text) => {
      if (btn) { btn.disabled = disabled; if (text) btn.textContent = text; }
      if (sbtn) { sbtn.disabled = disabled; if (text) sbtn.textContent = text; }
    };
    const defaultLabel = () => (state.service && state.service.installed) ? '重装并重启后台服务' : '一次授权后台服务';
    setBtns(true, '等待系统授权...');
    try {
      await API.installService();
      toast('请在系统弹窗完成 Touch ID / 密码授权...');
      const waitStart = Date.now();
      const poll = setInterval(async () => {
        if (Date.now() - waitStart > 45000) {
          clearInterval(poll);
          setBtns(false, defaultLabel());
          return;
        }
        if (Date.now() - waitStart < 1500) return;
        try {
          const res = await fetch('/', { cache: 'no-store' });
          if (res.ok) {
            clearInterval(poll);
            location.reload();
          }
        } catch (_) {}
      }, 800);
    } catch (err) {
      toast('授权失败：' + errMsg(err));
      setBtns(false, defaultLabel());
    }
  }

  async function upgradeDaemonService() {
    const ubtn = $('upgradeDaemonBannerBtn');
    const sbtn = $('installDaemonSettingsBtn');
    const setBusy = (busy, text) => {
      if (ubtn) { ubtn.disabled = busy; if (text) ubtn.textContent = text; }
      if (sbtn) { sbtn.disabled = busy; if (text) sbtn.textContent = text; }
    };
    setBusy(true, '正在升级后台服务...');
    try {
      const r = await API.upgradeService();
      toast(r && r.mode === 'silent' ? '已免密热升级后台服务，正在重连...' : '后台服务已升级并重启');
      const waitStart = Date.now();
      const poll = setInterval(async () => {
        if (Date.now() - waitStart > 25000) {
          clearInterval(poll);
          location.reload();
          return;
        }
        if (Date.now() - waitStart < 1200) return;
        try {
          const st = await API.fetchState();
          if (!st.backendUpgradeNeeded) {
            clearInterval(poll);
            location.reload();
          }
        } catch (_) {}
      }, 600);
    } catch (err) {
      toast('升级失败：' + errMsg(err));
      setBusy(false, '立即升级后台服务');
      if (sbtn) {
        sbtn.textContent = (state.service && state.service.installed) ? '升级/重启后台服务' : '一次授权后台服务';
      }
    }
  }

  async function uninstallDaemonService() {
    try {
      await API.uninstallService();
      toast('已卸载系统后台服务');
      await refreshState();
    } catch (err) {
      toast('卸载失败：' + errMsg(err));
    }
  }

  function dismissUpgradeBanner() {
    try {
      const key = state.backendBuildHash ? String(state.backendBuildHash) : 'legacy';
      localStorage.setItem('aether_dismissed_upgrade_hash', key);
    } catch (_) {}
    if ($('daemonUpgradeBanner')) $('daemonUpgradeBanner').classList.add('is-hidden');
  }

  window.playBrandBreakout = function () {
    const jail = $('brandJailBg');
    const svg = $('brandFreeformSvg');
    const canvas = $('brandBreakoutCanvas');
    if (!jail || !svg || !canvas) return;
    const ctx = canvas.getContext('2d');
    if (brandAnimRaf) cancelAnimationFrame(brandAnimRaf);

    const duration = 2200;
    const start = performance.now();
    const w = canvas.width;
    const h = canvas.height;
    const cx = w * 0.5;
    const cy = h * 0.5;
    const boxSize = 64;
    const bx = cx - boxSize * 0.5;
    const by = cy - boxSize * 0.5;
    const br = 16;

    function rrPath(x, y, rw, rh, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.arcTo(x + rw, y, x + rw, y + rh, r);
      ctx.arcTo(x + rw, y + rh, x, y + rh, r);
      ctx.arcTo(x, y + rh, x, y, r);
      ctx.arcTo(x, y, x + rw, y, r);
      ctx.closePath();
    }

    function frame(now) {
      const p = Math.min(1, (now - start) / duration);
      ctx.clearRect(0, 0, w, h);

      if (p < 0.36) {
        jail.style.opacity = '1';
        let sx = 0;
        let sy = 0;
        if (p > 0.10) {
          const amp = 2.6 * ((p - 0.10) / 0.26);
          sx = Math.sin(p * 125) * amp;
          sy = Math.cos(p * 105) * amp * 0.65;
        }
        const boxSX = p > 0.14 ? sx * 0.35 : 0;
        const boxSY = p > 0.14 ? sy * 0.35 : 0;
        jail.style.transform = `translate(${boxSX.toFixed(2)}px, ${boxSY.toFixed(2)}px)`;
        svg.style.transform = `translate(${sx.toFixed(2)}px, ${sy.toFixed(2)}px) scale(0.76)`;

        if (p > 0.10) {
          const crackT = (p - 0.10) / 0.26;
          const angles = [0.22, 0.98, 1.78, 2.52, 3.35, 4.12, 4.92, 5.68];
          const maxR = 32 * crackT;
          ctx.save();
          rrPath(bx + boxSX, by + boxSY, boxSize, boxSize, br);
          ctx.clip();
          ctx.lineCap = 'round';
          ctx.lineJoin = 'round';
          ctx.beginPath();
          for (let i = 0; i < 8; i++) {
            const a = angles[i];
            const p0x = cx + boxSX;
            const p0y = cy + boxSY;
            const p1x = p0x + Math.cos(a - 0.08) * maxR * 0.45;
            const p1y = p0y + Math.sin(a - 0.08) * maxR * 0.45;
            const p2x = p0x + Math.cos(a + 0.10) * maxR;
            const p2y = p0y + Math.sin(a + 0.10) * maxR;
            ctx.moveTo(p0x, p0y);
            ctx.lineTo(p1x, p1y);
            ctx.lineTo(p2x, p2y);
          }
          if (crackT > 0.35) {
            for (let i = 0; i < 8; i++) {
              const a1 = angles[i];
              const a2 = angles[(i + 1) % 8];
              const wr1 = maxR * 0.45;
              ctx.moveTo(cx + boxSX + Math.cos(a1 - 0.08) * wr1, cy + boxSY + Math.sin(a1 - 0.08) * wr1);
              ctx.lineTo(cx + boxSX + Math.cos(a2 - 0.08) * wr1, cy + boxSY + Math.sin(a2 - 0.08) * wr1);
              if (crackT > 0.62) {
                const wr2 = maxR * 0.78;
                ctx.moveTo(cx + boxSX + Math.cos(a1 + 0.05) * wr2, cy + boxSY + Math.sin(a1 + 0.05) * wr2);
                ctx.lineTo(cx + boxSX + Math.cos(a2 + 0.05) * wr2, cy + boxSY + Math.sin(a2 + 0.05) * wr2);
              }
            }
          }
          ctx.strokeStyle = `rgba(5, 132, 219, ${(0.5 + 0.5 * crackT).toFixed(2)})`;
          ctx.lineWidth = 3.2;
          ctx.stroke();
          ctx.strokeStyle = `rgba(200, 246, 255, ${(0.7 + 0.3 * crackT).toFixed(2)})`;
          ctx.lineWidth = 1.4;
          ctx.stroke();
          ctx.restore();
        }
        if (p > 0.24) {
          const rimT = (p - 0.24) / 0.12;
          rrPath(bx + boxSX, by + boxSY, boxSize, boxSize, br);
          ctx.strokeStyle = `rgba(14, 165, 233, ${(0.8 * rimT).toFixed(2)})`;
          ctx.lineWidth = 2.5;
          ctx.stroke();
        }
      } else {
        jail.style.opacity = '0';
        jail.style.transform = 'none';
        let scale = 1.0;
        if (p < 0.66) {
          const t = (p - 0.36) / 0.30;
          scale = 0.76 + (1.18 - 0.76) * (1 - Math.pow(1 - t, 3));
        } else {
          const t = (p - 0.66) / 0.34;
          scale = 1.18 - 0.18 * (1 - Math.pow(1 - t, 2));
        }
        svg.style.transform = `scale(${scale.toFixed(4)})`;

        if (p < 0.84) {
          const st = (p - 0.36) / 0.48;
          const easeOut = 1 - Math.pow(1 - st, 3);
          const fade = Math.pow(1 - st, 1.35);
          if (p < 0.48) {
            const ft = 1 - (p - 0.36) / 0.12;
            ctx.beginPath();
            ctx.arc(cx, cy, 20 + 24 * (1 - ft), 0, Math.PI * 2);
            ctx.fillStyle = `rgba(216, 247, 255, ${(0.75 * ft).toFixed(2)})`;
            ctx.fill();
          }
          ctx.beginPath();
          ctx.arc(cx, cy, 18 + 50 * easeOut, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(255, 255, 255, ${(0.88 * fade).toFixed(2)})`;
          ctx.lineWidth = 4 * fade + 0.6;
          ctx.stroke();

          ctx.beginPath();
          ctx.arc(cx, cy, 14 + 42 * easeOut, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(14, 165, 233, ${(0.85 * fade).toFixed(2)})`;
          ctx.lineWidth = 3 * fade + 0.5;
          ctx.stroke();

          const edges = [0, 1.02, 2.08, 3.12, 4.18, 5.22, Math.PI * 2];
          for (let i = 0; i < 6; i++) {
            const a0 = edges[i];
            const a1 = edges[i + 1];
            const mid = (a0 + a1) * 0.5;
            const dist = 36 * easeOut;
            const grav = 10 * st * st;
            const rot = st * 1.45 * (i % 2 === 0 ? 1 : -1);
            const cs = 1 - 0.18 * st;
            ctx.save();
            ctx.translate(cx + Math.cos(mid) * dist, cy + Math.sin(mid) * dist + grav);
            ctx.rotate(rot);
            ctx.scale(cs, cs);
            ctx.translate(-cx, -cy);
            ctx.beginPath();
            ctx.moveTo(cx, cy);
            ctx.lineTo(cx + Math.cos(a0) * 90, cy + Math.sin(a0) * 90);
            ctx.lineTo(cx + Math.cos(mid) * 90, cy + Math.sin(mid) * 90);
            ctx.lineTo(cx + Math.cos(a1) * 90, cy + Math.sin(a1) * 90);
            ctx.closePath();
            ctx.clip();
            rrPath(bx, by, boxSize, boxSize, br);
            ctx.fillStyle = `rgba(248, 251, 255, ${(0.96 * fade).toFixed(2)})`;
            ctx.fill();
            ctx.strokeStyle = `rgba(140, 171, 209, ${(0.85 * fade).toFixed(2)})`;
            ctx.lineWidth = 2.2;
            ctx.stroke();
            ctx.restore();
          }
        }
      }

      if (p < 1) {
        brandAnimRaf = requestAnimationFrame(frame);
      } else {
        ctx.clearRect(0, 0, w, h);
        jail.style.opacity = '0';
        jail.style.transform = 'none';
        svg.style.transform = 'none';
        brandAnimRaf = 0;
      }
    }
    brandAnimRaf = requestAnimationFrame(frame);
  };

  async function replayDockBreakout() {
    if (window.playBrandBreakout) window.playBrandBreakout();
    try {
      await API.replayDock();
      toast('已触发破狱动画');
    } catch (err) {
      if (navigator.platform && navigator.platform.indexOf('Mac') >= 0) {
        toast('无法重播：' + errMsg(err));
      } else {
        toast('已播放图标动效');
      }
    }
  }

  /* ==================== Mobile VPN & Root & Bootstrap ==================== */
  async function toggleSystemVpn() {
    const vpn = state.vpn || {};
    const currentlyOn = !!(vpn.enabled || vpn.native_active);
    try {
      if (currentlyOn) {
        await API.nativeVpnToggle(false);
        toast('已断开系统 VPN 隧道');
      } else {
        const mode = vpn.mode || 'global';
        const exitPeer = vpn.exit_peer || 'auto';
        await API.nativeVpnToggle(true, mode, exitPeer);
        if (API.isAndroidNative()) {
          toast('正在接管 Android 系统 VPN...');
        } else if (API.isIOSNative()) {
          toast('正在接管 iOS 系统 VPN...');
        } else {
          toast('用户态 VPN 路由器已激活');
        }
      }
      await refreshState();
    } catch (err) {
      toast('操作失败：' + errMsg(err));
    }
  }

  async function selectVpnMode(mode) {
    const vpn = state.vpn || {};
    const exitPeer = vpn.exit_peer || 'auto';
    const isOn = !!(vpn.enabled || vpn.native_active);
    try {
      if (isOn) {
        await API.nativeVpnToggle(true, mode, exitPeer);
      } else {
        await API.configureVPN(mode, exitPeer);
      }
      toast(mode === 'global' ? '已切换至全局加密出口' : '已切换至 Mesh 智能分流');
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function selectVpnExitPeer(peerId) {
    const vpn = state.vpn || {};
    const mode = vpn.mode || 'global';
    const isOn = !!(vpn.enabled || vpn.native_active);
    try {
      if (isOn) {
        await API.nativeVpnToggle(true, mode, peerId);
      } else {
        await API.configureVPN(mode, peerId);
      }
      toast('已设置出口设备：' + (peerId === 'auto' ? '自动优选' : peerId));
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  async function runVpnProbe() {
    const badge = $('vpnProbeBadge');
    if (badge) {
      badge.textContent = '探测中...';
      badge.className = 'pill pill-amber';
    }
    try {
      const r = await API.probeVPN();
      if (r && r.ok) {
        if (badge) {
          badge.textContent = '正常 · ' + Number(r.rtt_ms || 0).toFixed(2) + ' ms';
          badge.className = 'pill pill-green';
        }
        toast('网关 10.24.0.1 隧道回环正常');
        await refreshState();
      } else {
        throw new Error((r && r.error) || '未知错误');
      }
    } catch (err) {
      if (badge) {
        badge.textContent = '异常';
        badge.className = 'pill pill-muted';
      }
      toast('自检失败：' + errMsg(err));
    }
  }

  function dismissRootPrompt(remember) {
    if (remember) {
      try { localStorage.setItem('aether_hide_root_prompt', '1'); } catch (_) {}
    }
    closeModal('rootPromptSheet');
  }

  async function requestAndroidRootVisionTCP() {
    if (!API.isAndroidNative()) {
      return toast('仅 Android 客户端支持 Root 提权');
    }
    const btn = $('btnGrantRootNow');
    const vbtn = $('vpnRootActionBtn');
    const errEl = $('rootPromptError');
    if (errEl) errEl.classList.add('is-hidden');
    if (btn) { btn.disabled = true; btn.textContent = '正在请求 Root 授权，请在弹窗点允许...'; }
    if (vbtn) { vbtn.disabled = true; vbtn.textContent = '正在提权重启引擎...'; }
    toast('正在请求 Root 授权，请留意超级用户弹窗...');
    try {
      const res = await API.nativeRequestRoot();
      if (res && res.ok && res.visiontcp_supported) {
        closeModal('rootPromptSheet');
        toast('Root 授权成功，原生 VisionTCP 已启用！');
        await refreshState();
      } else {
        const msg = (res && res.error) || '未能获取 Root 权限（若使用 KernelSU / APatch 请先在管理器授权 AetherMesh）';
        if (errEl) {
          errEl.textContent = msg;
          errEl.classList.remove('is-hidden');
        }
        openModal('rootPromptSheet');
        toast('未获取 Root 权限');
      }
    } catch (err) {
      toast('Root 提权异常：' + errMsg(err));
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '立即授予 Root 权限并启用 VisionTCP'; }
      if (vbtn) { vbtn.disabled = false; vbtn.textContent = '授予 Root 并开启 VisionTCP'; }
    }
  }

  async function disableAndroidRootVisionTCP() {
    if (!API.isAndroidNative()) return;
    toast('正在切回普通权限引擎...');
    try {
      await API.nativeDisableRoot();
      toast('已切回普通模式（Real TCP / WebRTC）');
      await refreshState();
    } catch (err) {
      toast('切换失败：' + errMsg(err));
    }
  }

  async function saveAndDialBootstrap(rawInput) {
    const raw = String(rawInput || '').trim();
    try {
      const r = await API.configureBootstrap(raw);
      if (r.connected && r.connected.length > 0) {
        toast('已直连引导地址：' + r.connected[0]);
      } else if (r.errors && r.errors.length > 0) {
        toast('已保存地址，拨号提示：' + r.errors[0]);
      } else {
        toast('已更新公网引导地址');
      }
      bootstrapSynced = false;
      await refreshState();
    } catch (err) {
      toast('配置失败：' + errMsg(err));
    }
  }

  /* ==================== Topology & Devices ==================== */
  function ensureTopology() {
    if (topoCtrl || !window.AetherTopology) return;
    const canvas = $('topologyCanvas');
    if (!canvas) return;
    topoCtrl = window.AetherTopology.create(canvas, {
      onSelectPeer: function (peerOrSelf, nodeId) {
        if (!nodeId || nodeId === TOPO_SELF_KEY || (peerOrSelf && peerOrSelf.self)) {
          topoSelectedId = TOPO_SELF_KEY;
          renderTopologyDetail();
          return;
        }
        const id = (peerOrSelf && peerOrSelf.node_id) || nodeId;
        selectPeer(id, true);
        if (state.profile === 'mobile' && peerOrSelf && peerOrSelf.node_id) {
          openDeviceTool(peerOrSelf);
        }
      }
    });
  }

  function setTopoViewMode(mode) {
    topoViewMode = mode;
    if ($('btnTopoModeSplit')) $('btnTopoModeSplit').classList.toggle('active', mode === 'split');
    if ($('btnTopoModeGraph')) $('btnTopoModeGraph').classList.toggle('active', mode === 'graph');
    if ($('btnTopoModeList')) $('btnTopoModeList').classList.toggle('active', mode === 'list');

    const bodyEl = $('topoBody');
    const cardsEl = $('deviceCardsSection');
    if (bodyEl) bodyEl.classList.toggle('is-hidden', mode === 'list');
    if (cardsEl) cardsEl.classList.toggle('is-hidden', mode === 'graph');

    if (mode !== 'list') {
      requestAnimationFrame(() => {
        if (topoCtrl) topoCtrl.resize();
      });
    }
  }

  function selectPeer(id, skipTopoSync) {
    selectedNode = id || '';
    topoSelectedId = id || TOPO_SELF_KEY;
    if ($('sysinfoBox')) $('sysinfoBox').classList.add('is-hidden');
    if (!skipTopoSync && topoCtrl) {
      topoCtrl.selectNode(topoSelectedId);
    }
    render();
    if (currentTab === 'console' && state.caps.terminal_ws && state.connected && id) {
      syncAndAutoAttach(id);
    }
  }

  function renderTopologyDetail() {
    const card = $('topoDetailCard');
    if (!card) return;
    clearNode(card);
    const peers = state.peers || [];
    const selfId = state.nodeId || state.displayName || '本机';

    if (topoSelectedId && topoSelectedId !== TOPO_SELF_KEY && !peers.some(p => p.node_id === topoSelectedId)) {
      topoSelectedId = '';
    }
    if (!topoSelectedId) {
      topoSelectedId = (selectedNode && peers.some(p => p.node_id === selectedNode))
        ? selectedNode
        : (peers.length > 0 ? peers[0].node_id : TOPO_SELF_KEY);
    }

    const peer = topoSelectedId === TOPO_SELF_KEY ? null : peers.find(p => p.node_id === topoSelectedId);

    if (!peer) {
      const head = document.createElement('div');
      head.className = 'topo-detail-head';
      const titleWrap = document.createElement('div');
      const nameEl = document.createElement('div');
      nameEl.className = 'topo-detail-name';
      nameEl.textContent = selfId;
      const subEl = document.createElement('div');
      subEl.className = 'topo-detail-sub';
      subEl.textContent = '中心本机端点';
      titleWrap.appendChild(nameEl);
      titleWrap.appendChild(subEl);
      head.appendChild(titleWrap);
      head.appendChild(makePill(state.connected ? 'pill-green' : 'pill-muted', state.connected ? '在线' : '离线'));
      card.appendChild(head);

      const badges = document.createElement('div');
      badges.className = 'topo-detail-badges';
      badges.appendChild(makePill(state.visionTCPSupported ? 'pill-green' : 'pill-blue', state.visionTCPSupported ? 'VisionTCP 就绪' : 'Real TCP'));
      if (state.caps.tun_desktop) {
        badges.appendChild(makePill(state.tunActive ? 'pill-green' : 'pill-muted', state.tunActive ? ((state.tunIface || 'TUN') + ' 运行中') : '虚拟网卡未开'));
      }
      card.appendChild(badges);

      const kvList = document.createElement('div');
      kvList.className = 'topo-kv-list';
      const directCnt = peers.filter(p => p.direct).length;
      const relayCnt = peers.filter(p => !p.direct).length;

      const addKV = (label, valText, copyVal) => {
        const kv = document.createElement('div');
        kv.className = 'topo-kv';
        const lb = document.createElement('div');
        lb.className = 'topo-kv-label';
        lb.textContent = label;
        const vr = document.createElement('div');
        vr.className = 'topo-kv-val';
        const span = document.createElement('span');
        span.className = 'topo-kv-mono';
        span.textContent = valText;
        vr.appendChild(span);
        if (copyVal) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn-xs btn-ghost';
          btn.textContent = '复制';
          btn.addEventListener('click', () => copyText(copyVal));
          vr.appendChild(btn);
        }
        kv.appendChild(lb);
        kv.appendChild(vr);
        kvList.appendChild(kv);
      };

      addKV('本机虚拟 IP', state.virtualIp || '未分配', state.virtualIp || '');
      addKV('链路统计', `共 ${peers.length} 台对端 · ${directCnt} 直连 / ${relayCnt} 多跳`);
      const sid = state.accountId || '';
      const shortSid = sid ? (sid.slice(0, 14) + '…' + sid.slice(-8)) : '—';
      addKV('公开账号 ID', shortSid, sid);
      card.appendChild(kvList);

      const hint = document.createElement('p');
      hint.className = 'muted-note no-margin';
      hint.textContent = '点击画布中的任意对端设备圆点，可查看完整传输链路、互联邻居与一键操作。';
      card.appendChild(hint);
      return;
    }

    const head = document.createElement('div');
    head.className = 'topo-detail-head';
    const titleWrap = document.createElement('div');
    const nameEl = document.createElement('div');
    nameEl.className = 'topo-detail-name';
    nameEl.textContent = peer.node_id;
    const isTarget = selectedNode === peer.node_id;
    const subEl = document.createElement('div');
    subEl.className = 'topo-detail-sub';
    subEl.textContent = `${peer.os || '?'} / ${peer.arch || '?'}${isTarget ? ' · 当前目标' : ''}`;
    titleWrap.appendChild(nameEl);
    titleWrap.appendChild(subEl);
    head.appendChild(titleWrap);
    head.appendChild(makePill(peer.direct ? 'pill-green' : (peer.hops > 0 ? 'pill-amber' : 'pill-muted'), formatHopText(peer)));
    card.appendChild(head);

    const badges = document.createElement('div');
    badges.className = 'topo-detail-badges';
    const proto = formatPeerTransport(peer);
    if (proto.label) badges.appendChild(makePill(proto.cls, proto.label));
    if (peer.friend) {
      badges.appendChild(makePill(peer.scope === 'control' ? 'pill-amber' : 'pill-muted', peer.scope === 'control' ? '单向受控' : ('好友:' + (peer.scope || 'chat'))));
    } else {
      badges.appendChild(makePill('pill-blue', '自有设备'));
    }
    if (peer.lan) badges.appendChild(makePill('pill-green', 'LAN'));
    card.appendChild(badges);

    const kvList = document.createElement('div');
    kvList.className = 'topo-kv-list';
    const addPeerKV = (label, valText, copyVal) => {
      const kv = document.createElement('div');
      kv.className = 'topo-kv';
      const lb = document.createElement('div');
      lb.className = 'topo-kv-label';
      lb.textContent = label;
      const vr = document.createElement('div');
      vr.className = 'topo-kv-val';
      const span = document.createElement('span');
      span.className = 'topo-kv-mono';
      span.textContent = valText;
      vr.appendChild(span);
      if (copyVal) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-xs btn-ghost';
        btn.textContent = '复制';
        btn.addEventListener('click', () => copyText(copyVal));
        vr.appendChild(btn);
      }
      kv.appendChild(lb);
      kv.appendChild(vr);
      kvList.appendChild(kv);
    };

    addPeerKV('虚拟 IP', peer.virtual_ip || '未分配', peer.virtual_ip || '');
    addPeerKV('魔法域名', peer.node_id + '.mesh', peer.node_id + '.mesh');
    addPeerKV('远端地址', peer.remote_addr || '中继/隐身隧道');
    const routeText = peer.direct
      ? (selfId + ' → ' + peer.node_id)
      : (Array.isArray(peer.route) && peer.route.length
        ? peer.route.join(' → ')
        : (peer.next_hop ? (selfId + ' → ' + peer.next_hop + ' → ' + peer.node_id) : '多跳加密隧道'));
    addPeerKV('路由路径' + (peer.hops > 0 ? ` (${peer.hops} 跳)` : ''), routeText);

    const nbrs = Array.isArray(peer.display_neighbors) ? peer.display_neighbors : [];
    const nbrKv = document.createElement('div');
    nbrKv.className = 'topo-kv';
    const nbrLb = document.createElement('div');
    nbrLb.className = 'topo-kv-label';
    nbrLb.textContent = `互联邻居 (${nbrs.length})`;
    const nbrWrap = document.createElement('div');
    nbrWrap.className = 'topo-nbr-list';
    if (nbrs.length === 0) {
      const emptyNbr = document.createElement('span');
      emptyNbr.className = 'muted-note no-margin';
      emptyNbr.textContent = '暂无上报互联邻居';
      nbrWrap.appendChild(emptyNbr);
    } else {
      nbrs.forEach(nb => {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'topo-nbr-chip';
        chip.textContent = nb;
        chip.addEventListener('click', () => {
          topoSelectedId = nb === state.nodeId ? TOPO_SELF_KEY : nb;
          if (topoCtrl) topoCtrl.selectNode(topoSelectedId);
          renderTopologyDetail();
        });
        nbrWrap.appendChild(chip);
      });
    }
    nbrKv.appendChild(nbrLb);
    nbrKv.appendChild(nbrWrap);
    kvList.appendChild(nbrKv);
    card.appendChild(kvList);

    const actions = document.createElement('div');
    actions.className = 'topo-detail-actions';

    const mkActionBtn = (label, cls, fn) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn ' + cls;
      b.textContent = label;
      b.addEventListener('click', fn);
      actions.appendChild(b);
    };

    mkActionBtn(isTarget ? '已是当前目标' : '设为当前目标', isTarget ? 'btn-ghost' : 'btn-primary', () => {
      selectPeer(peer.node_id);
      toast('已设为当前目标：' + peer.node_id);
    });
    if (canRemoteDesktop()) {
      mkActionBtn(tr('act_desktop'), 'btn-primary', () => openRemoteDesktop(peer.node_id, { viewOnly: false }));
      mkActionBtn(tr('act_view_only'), 'btn-ghost', () => openRemoteDesktop(peer.node_id, { viewOnly: true }));
    }
    if (canFileTransfer()) {
      mkActionBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(peer.node_id));
    }
    mkActionBtn('打开交互终端', 'btn-ghost', () => openInteractiveTerminal(peer.node_id));
    mkActionBtn('命令执行与系统详情', 'btn-ghost', () => openDeviceTool(peer));
    if (state.caps.chat) {
      mkActionBtn('发送端到端消息', 'btn-ghost', () => openChatRoom(peer.node_id, peer.node_id));
    }
    card.appendChild(actions);
  }

  function buildOSIconBadge(osName) {
    const raw = String(osName || '').toLowerCase();
    const wrap = document.createElement('div');
    let cls = 'uu-os-badge';
    if (raw.indexOf('darwin') >= 0 || raw.indexOf('mac') >= 0) cls += ' os-mac';
    else if (raw.indexOf('win') >= 0) cls += ' os-win';
    else if (raw.indexOf('android') >= 0 || raw.indexOf('ios') >= 0) cls += ' os-mobile';
    else cls += ' os-linux';
    wrap.className = cls;

    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '20');
    svg.setAttribute('height', '20');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.9');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');

    if (raw.indexOf('android') >= 0 || raw.indexOf('ios') >= 0) {
      const r = document.createElementNS(ns, 'rect');
      r.setAttribute('x', '6'); r.setAttribute('y', '2'); r.setAttribute('width', '12'); r.setAttribute('height', '20'); r.setAttribute('rx', '2.5');
      const l = document.createElementNS(ns, 'line');
      l.setAttribute('x1', '10'); l.setAttribute('y1', '18'); l.setAttribute('x2', '14'); l.setAttribute('y2', '18');
      svg.appendChild(r); svg.appendChild(l);
    } else if (raw.indexOf('win') >= 0) {
      [[3, 3, 8, 8], [13, 3, 8, 8], [3, 13, 8, 8], [13, 13, 8, 8]].forEach(b => {
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', String(b[0])); rect.setAttribute('y', String(b[1]));
        rect.setAttribute('width', String(b[2])); rect.setAttribute('height', String(b[3])); rect.setAttribute('rx', '1.5');
        svg.appendChild(rect);
      });
    } else {
      const r = document.createElementNS(ns, 'rect');
      r.setAttribute('x', '2'); r.setAttribute('y', '3'); r.setAttribute('width', '20'); r.setAttribute('height', '14'); r.setAttribute('rx', '2.2');
      const l1 = document.createElementNS(ns, 'line');
      l1.setAttribute('x1', '8'); l1.setAttribute('y1', '21'); l1.setAttribute('x2', '16'); l1.setAttribute('y2', '21');
      const l2 = document.createElementNS(ns, 'line');
      l2.setAttribute('x1', '12'); l2.setAttribute('y1', '17'); l2.setAttribute('x2', '12'); l2.setAttribute('y2', '21');
      svg.appendChild(r); svg.appendChild(l1); svg.appendChild(l2);
    }
    wrap.appendChild(svg);
    return wrap;
  }

  function formatLatencyBadge(p) {
    if (p && p.rtt_ms > 0) return { cls: 'pill-green', text: Math.round(p.rtt_ms) + ' ms' };
    if (p && p.lan) return { cls: 'pill-green', text: uiLang === 'en' ? 'LAN · <2ms' : '局域网 · <2ms' };
    if (p && p.direct) return { cls: 'pill-green', text: uiLang === 'en' ? 'P2P · 1 hop' : '直连 · 1跳' };
    if (p && p.hops > 0) return { cls: 'pill-amber', text: (uiLang === 'en' ? 'Relay · ' : '中继 · ') + p.hops + (uiLang === 'en' ? 'h' : '跳') };
    return { cls: 'pill-muted', text: formatHopText(p) };
  }

  function createUUDeviceCard(p) {
    const card = document.createElement('div');
    card.className = 'device-card-item uu-device-card' + (p.node_id === selectedNode ? ' selected' : '');

    const head = document.createElement('div');
    head.className = 'uu-card-head';

    const idWrap = document.createElement('div');
    idWrap.className = 'uu-card-id-wrap';
    idWrap.appendChild(buildOSIconBadge(p.os));

    const titleCol = document.createElement('div');
    titleCol.className = 'uu-card-title-col';
    const titleRow = document.createElement('div');
    titleRow.className = 'uu-card-title-row';
    const dot = document.createElement('span');
    dot.className = 'logo-dot online';
    const title = document.createElement('div');
    title.className = 'device-card-title';
    title.textContent = p.node_id;
    titleRow.appendChild(dot);
    titleRow.appendChild(title);

    const sub = document.createElement('div');
    sub.className = 'uu-card-sub';
    const osText = document.createElement('span');
    osText.textContent = (p.os || '?') + ' / ' + (p.arch || '?');
    sub.appendChild(osText);
    if (p.virtual_ip) {
      const vipBtn = document.createElement('button');
      vipBtn.type = 'button';
      vipBtn.className = 'uu-card-vip-btn';
      vipBtn.textContent = p.virtual_ip;
      vipBtn.title = '点击复制虚拟 IP';
      vipBtn.addEventListener('click', ev => {
        ev.stopPropagation();
        copyText(p.virtual_ip);
      });
      sub.appendChild(vipBtn);
    }
    titleCol.appendChild(titleRow);
    titleCol.appendChild(sub);
    idWrap.appendChild(titleCol);

    const badges = document.createElement('div');
    badges.className = 'uu-card-badges';
    const proto = formatPeerTransport(p);
    badges.appendChild(makePill(proto.cls, proto.label || 'Mesh', p.remote_addr || ''));
    const lat = formatLatencyBadge(p);
    badges.appendChild(makePill(lat.cls, lat.text));
    head.appendChild(idWrap);
    head.appendChild(badges);
    card.appendChild(head);

    const meta = document.createElement('div');
    meta.className = 'device-card-meta';
    meta.appendChild(makePill(
      p.friend ? (p.scope === 'control' ? 'pill-amber' : 'pill-muted') : 'pill-blue',
      p.friend ? (p.scope === 'control' ? '单向受控' : (tr('owner_friend') + ':' + (p.scope || 'chat'))) : tr('owner_self')
    ));
    if (p.remote_addr) {
      const addrEl = document.createElement('span');
      addrEl.className = 'mono';
      addrEl.textContent = p.remote_addr;
      meta.appendChild(addrEl);
    }
    card.appendChild(meta);

    const actRow = document.createElement('div');
    actRow.className = 'uu-card-actions';
    const mkBtn = (label, cls, handler) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-xs ' + cls;
      b.textContent = label;
      b.addEventListener('click', handler);
      actRow.appendChild(b);
    };
    if (canRemoteDesktop()) {
      mkBtn(tr('act_desktop'), 'btn-primary', () => openRemoteDesktop(p.node_id, { viewOnly: false }));
      mkBtn(tr('act_view_only'), 'btn-ghost', () => openRemoteDesktop(p.node_id, { viewOnly: true }));
    }
    if (canFileTransfer()) {
      mkBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(p.node_id));
    }
    mkBtn(tr('act_term'), 'btn-ghost', () => openInteractiveTerminal(p.node_id));
    mkBtn(tr('act_more'), 'btn-ghost', () => openDeviceTool(p));
    card.appendChild(actRow);
    return card;
  }

  function renderDeviceCards(peers) {
    const listEl = $('deviceCardsList');
    const countBadge = $('deviceListCountBadge');
    if (countBadge) countBadge.textContent = peers.length + (uiLang === 'en' ? '' : ' 台');
    if (!listEl) return;
    clearNode(listEl);

    if (peers.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = state.connected
        ? '正在通过去中心化引导与局域网发现同账号设备...'
        : '尚未连接 Mesh 网络，请先登录或点击连接';
      listEl.appendChild(empty);
      return;
    }

    peers.forEach(p => {
      listEl.appendChild(createUUDeviceCard(p));
    });
  }

  /* ==================== Device Quick Tool Sheet & Commands ==================== */
  function openDeviceTool(peer) {
    if (!peer) return;
    activeToolTarget = peer.node_id;
    selectPeer(peer.node_id);
    if ($('toolSheetTitle')) $('toolSheetTitle').textContent = peer.node_id;
    if ($('toolSheetMeta')) {
      $('toolSheetMeta').textContent = ((peer.transport || 'mesh').toUpperCase()) + ' · ' + (peer.remote_addr || peer.virtual_ip || '');
    }
    const badges = $('toolSheetBadges');
    if (badges) {
      clearNode(badges);
      const proto = formatPeerTransport(peer);
      if (proto.label) badges.appendChild(makePill(proto.cls, proto.label));
      badges.appendChild(makePill(peer.direct ? 'pill-green' : 'pill-amber', formatHopText(peer)));
      if (peer.virtual_ip) badges.appendChild(makePill('pill-blue', peer.virtual_ip));
    }
    const out = $('toolSheetOutput');
    if (out) {
      out.classList.add('is-hidden');
      out.textContent = '';
    }
    openModal('deviceToolSheet');
  }

  async function runSysInfoTo(target, outEl) {
    if (!target) return toast('请先选择设备');
    if (!outEl) return;
    outEl.classList.remove('is-hidden');
    outEl.textContent = '正在查询 ' + target + ' 系统信息...';
    try {
      const r = await API.fetchSysInfo(target);
      outEl.textContent = JSON.stringify(r, null, 2);
    } catch (err) {
      outEl.textContent = '查询失败：' + errMsg(err);
    }
  }

  async function runExecTo(target, command, outEl) {
    if (!target) return toast('请先选择设备');
    const cmd = String(command || '').trim();
    if (!cmd) return toast('请输入要执行的命令');
    if (!outEl) return;
    outEl.classList.remove('is-hidden');
    outEl.textContent = '正在执行：' + cmd + ' ...';
    try {
      const r = await API.execCommand(target, cmd);
      outEl.textContent = (r.stdout || '') + (r.stderr ? ('\n[stderr]\n' + r.stderr) : '') + `\n(via=${r.via || '-'}, exit=${r.exit_code})`;
    } catch (err) {
      outEl.textContent = '执行失败：' + errMsg(err);
    }
  }

  /* ==================== Unified Terminal (AetherTerminal) ==================== */
  let termSyncBusy = false;

  async function syncAndAutoAttach(target) {
    if (!termCtrl || !state.caps.terminal_ws || !state.connected || termSyncBusy) return;
    termSyncBusy = true;
    try {
      const list = await termCtrl.listSessions(target);
      if (!list || list.length === 0) return;
      const curId = termCtrl.activePtyId();
      const curTab = list.find(x => (x.id || x.session_id) === curId);
      if (!curTab || (target && curTab.target !== target && list.some(x => x.target === target && x.alive))) {
        const candidate = list.find(x => x.target === target && x.alive)
          || list.find(x => x.alive)
          || list[list.length - 1];
        if (candidate && (candidate.id || candidate.session_id) !== curId) {
          await termCtrl.attach(candidate.target || target, candidate.id || candidate.session_id);
          renderPTYTabs();
        }
      }
    } catch (_) {
    } finally {
      termSyncBusy = false;
    }
  }

  function ensureTerminal() {
    if (termCtrl || !window.AetherTerminal) return;
    const host = $('xtermHost');
    if (!host) return;
    termCtrl = window.AetherTerminal.create(host, {
      theme: state.profile === 'mobile' ? 'dark' : 'light',
      profile: state.profile,
      caps: state.caps,
      onStatus: function (st) {
        const dot = $('ptyStatusDot');
        const txt = $('ptyStatusText');
        const closeBtn = $('btnClosePTY');
        const isAlive = Boolean(st && st.alive);
        if (dot) dot.className = 'pty-dot' + (isAlive ? '' : ' dead');
        if (txt) {
          const parts = [];
          if (st && st.target) parts.push(st.target);
          if (st && st.shell) parts.push(st.shell);
          if (st && st.cwd) parts.push(st.cwd);
          if (st && st.message) parts.push(st.message);
          else if (st && st.state) parts.push(st.state);
          txt.textContent = parts.join(' · ') || '交互式终端就绪';
        }
        if (closeBtn) {
          closeBtn.classList.toggle('is-hidden', !(st && (st.connected || st.alive || st.ptyId)));
        }
        renderPTYTabs();
      },
      onSessions: function (sessions, activeId) {
        termSessions = Array.isArray(sessions) ? sessions : [];
        if (activeId !== undefined) termActivePtyId = activeId || '';
        else if (termCtrl && typeof termCtrl.activePtyId === 'function') {
          termActivePtyId = termCtrl.activePtyId() || '';
        }
        renderPTYTabs();
      }
    });
    termCtrl.setProfile(state.profile, state.caps);
  }

  function renderPTYTabs() {
    const bar = $('ptyTabBar');
    if (!bar) return;
    clearNode(bar);
    const activeId = (termCtrl && typeof termCtrl.activePtyId === 'function' && termCtrl.activePtyId()) || termActivePtyId;

    if (!termSessions || termSessions.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'muted-note no-margin';
      empty.textContent = '暂无打开的交互式终端 — 点击「+ 新建终端」开启交互会话';
      bar.appendChild(empty);
      return;
    }

    termSessions.forEach(t => {
      const tabId = t.id || t.session_id || t.pty_id || '';
      const tab = document.createElement('div');
      tab.className = 'pty-tab' + (tabId === activeId ? ' active' : '');
      tab.addEventListener('click', () => {
        if (termCtrl) termCtrl.attach(t.target || selectedNode, tabId);
      });
      const dot = document.createElement('span');
      dot.className = 'pty-dot' + (t.alive === false ? ' dead' : '');
      const lbl = document.createElement('span');
      lbl.textContent = `${t.target || 'local'} (${t.shell || 'shell'})`;
      const xBtn = document.createElement('button');
      xBtn.type = 'button';
      xBtn.className = 'pty-x';
      xBtn.textContent = '×';
      xBtn.addEventListener('click', async ev => {
        ev.stopPropagation();
        if (termCtrl) {
          try { await termCtrl.close(tabId); } catch (_) {}
        }
      });
      tab.appendChild(dot);
      tab.appendChild(lbl);
      tab.appendChild(xBtn);
      bar.appendChild(tab);
    });
  }

  function syncTerminalTargetSelect() {
    const sel = $('ptyTargetSelect');
    if (!sel) return;
    const prev = sel.value;
    clearNode(sel);

    if (state.caps.termux_wizard) {
      const optLocal = document.createElement('option');
      optLocal.value = 'local';
      optLocal.textContent = 'local · 本机 Termux';
      sel.appendChild(optLocal);
    }
    (state.peers || []).forEach(p => {
      const opt = document.createElement('option');
      opt.value = p.node_id;
      opt.textContent = p.node_id + (p.os ? ` (${p.os})` : '');
      sel.appendChild(opt);
    });

    const hasOpt = val => Array.from(sel.options).some(o => o.value === val);
    if (selectedNode && hasOpt(selectedNode)) {
      sel.value = selectedNode;
    } else if (prev && hasOpt(prev)) {
      sel.value = prev;
    } else if (sel.options.length > 0) {
      sel.value = sel.options[0].value;
    }
  }

  async function openInteractiveTerminal(targetOverride) {
    const target = targetOverride || ($('ptyTargetSelect') && $('ptyTargetSelect').value) || selectedNode || (state.caps.termux_wizard ? 'local' : '');
    if (!target) return toast('请先选择目标设备');
    if (target !== 'local') {
      selectedNode = target;
    }
    switchTab('console');
    syncTerminalTargetSelect();
    if ($('ptyTargetSelect') && Array.from($('ptyTargetSelect').options).some(o => o.value === target)) {
      $('ptyTargetSelect').value = target;
    }
    ensureTerminal();
    if (!termCtrl) return toast('终端模块未就绪');
    const shell = ($('ptyShellSel') && $('ptyShellSel').value) || 'auto';
    toast(`正在打开 ${target === 'local' ? '本机 Termux' : target} 交互式终端...`);
    try {
      termCtrl.setProfile(state.profile, state.caps);
      await termCtrl.open(target, { shell });
      termCtrl.fit();
    } catch (err) {
      toast('打开终端失败：' + errMsg(err));
    }
  }

  window.aetherOpenTerminal = function (target) {
    openInteractiveTerminal(target || 'local');
  };

  /* ==================== Termux Setup Wizard ==================== */
  async function openTermuxSetupSheet() {
    openModal('termuxSetupSheet');
    const badge = $('termuxSheetBadge');
    if (badge) {
      badge.textContent = '检测中...';
      badge.className = 'pill pill-muted';
    }
    try {
      const st = await API.fetchTermuxStatus();
      termCachedStatus = st;
      if ($('termuxSetupCmdBox')) $('termuxSetupCmdBox').textContent = st.setup_command || 'pkg install -y openssh && sshd';
      if ($('termuxHostPortInput')) $('termuxHostPortInput').value = st.host_port || '127.0.0.1:8022';
      if (badge) {
        if (st.mode === 'ssh') {
          badge.textContent = 'Termux SSH 已连通';
          badge.className = 'pill pill-green';
        } else if (st.mode === 'root_su') {
          badge.textContent = 'Root 直连 Termux 可用';
          badge.className = 'pill pill-green';
        } else {
          badge.textContent = '未检测到 127.0.0.1:8022';
          badge.className = 'pill pill-amber';
        }
      }
    } catch (err) {
      if (badge) {
        badge.textContent = '检测失败';
        badge.className = 'pill pill-red';
      }
      toast(errMsg(err));
    }
  }

  async function copyAndOpenTermux() {
    const cmd = (termCachedStatus && termCachedStatus.setup_command) || ($('termuxSetupCmdBox') && $('termuxSetupCmdBox').textContent) || '';
    await copyText(cmd);
    if (API && typeof API.nativeLaunchTermux === 'function') {
      const ok = API.nativeLaunchTermux();
      if (!ok && API.isAndroidNative()) {
        toast('命令已复制；未检测到本机安装 Termux 应用');
      }
    }
  }

  function wakeTermuxService() {
    if (API && API.isAndroidNative() && typeof API.nativeWakeTermux === 'function') {
      const res = API.nativeWakeTermux();
      if (res === 'ok') {
        toast('已向 Termux 发送 sshd 唤醒指令，正在检测...');
        setTimeout(openTermuxSetupSheet, 900);
        return;
      }
      toast('唤醒失败（需在 Termux 开启 allow-external-apps=true）：' + res);
      return;
    }
    toast('仅在 Android 客户端支持后台唤醒 Termux');
  }

  async function saveTermuxSettings() {
    const hostPort = (($('termuxHostPortInput') && $('termuxHostPortInput').value) || '').trim();
    const password = ($('termuxPassInput') && $('termuxPassInput').value) || '';
    const body = { host_port: hostPort };
    if (password) body.password = password;
    try {
      const r = await API.configureTermux(body);
      if ($('termuxPassInput')) $('termuxPassInput').value = '';
      toast(r.termux && r.termux.ssh_reachable ? '已保存并连通 Termux SSH' : '已保存配置，请确认 Termux 内 sshd 已运行');
      await openTermuxSetupSheet();
      await refreshState();
    } catch (err) {
      toast('保存失败：' + errMsg(err));
    }
  }

  /* ==================== Remote Desktop Controller (AetherDesktop) ==================== */
  function ensureDesktop() {
    if (desktopCtrl || !window.AetherDesktop) return;
    desktopCtrl = window.AetherDesktop.create({
      api: API,
      lang: uiLang,
      onToast: toast,
      getPeer: id => (state.peers || []).find(p => p.node_id === id) || null,
      onClose: () => render()
    });
  }

  function syncDesktopHub() {
    const sel = $('desktopTargetSelect');
    const peers = state.peers || [];
    if (sel) {
      const prev = sel.value;
      clearNode(sel);
      peers.forEach(p => {
        const opt = document.createElement('option');
        opt.value = p.node_id;
        opt.textContent = p.node_id + (p.os ? ` (${p.os})` : '');
        sel.appendChild(opt);
      });
      const hasOpt = val => Array.from(sel.options).some(o => o.value === val);
      if (selectedNode && hasOpt(selectedNode)) sel.value = selectedNode;
      else if (prev && hasOpt(prev)) sel.value = prev;
      else if (sel.options.length > 0) sel.value = sel.options[0].value;
    }

    const grid = $('desktopLauncherGrid');
    if (grid) {
      clearNode(grid);
      if (peers.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = state.connected
          ? '正在等待在线设备上线，上线后即可一键进入全屏远程桌面'
          : '请先连接 Mesh 网络后选择任意电脑发起远程桌面';
        grid.appendChild(empty);
      } else {
        peers.forEach(p => {
          grid.appendChild(createUUDeviceCard(p));
        });
      }
    }

    if (desktopCtrl && desktopCtrl.isOpen()) {
      const activePeer = peers.find(p => p.node_id === selectedNode);
      if (activePeer) desktopCtrl.setPeer(activePeer);
    }
  }

  async function openRemoteDesktop(targetOverride, opts) {
    opts = opts || {};
    const tgt = targetOverride || ($('desktopTargetSelect') && $('desktopTargetSelect').value) || selectedNode;
    if (!tgt) return toast('请先选择一台在线设备');
    selectedNode = tgt;
    ensureDesktop();
    if (!desktopCtrl) return toast('远程桌面模块未就绪');
    const peer = (state.peers || []).find(p => p.node_id === tgt) || tgt;
    const fps = opts.fps || (parseInt(($('desktopFPS') && $('desktopFPS').value) || '15', 10) || 15);
    const quality = opts.quality || (parseInt(($('desktopQuality') && $('desktopQuality').value) || '72', 10) || 72);
    const maxWidth = opts.maxWidth || (parseInt(($('desktopMaxWidth') && $('desktopMaxWidth').value) || '1280', 10) || 1280);
    await desktopCtrl.open(peer, {
      viewOnly: Boolean(opts.viewOnly),
      fps,
      quality,
      maxWidth
    });
  }

  function openFileTransfer(targetOverride, initialPath) {
    const tgt = targetOverride || ($('desktopTargetSelect') && $('desktopTargetSelect').value) || selectedNode;
    if (!tgt) return toast('请先选择一台在线设备');
    selectedNode = tgt;
    ensureDesktop();
    if (!desktopCtrl) return toast('文件传输模块未就绪');
    desktopCtrl.openFileManager(tgt, initialPath);
  }

  /* ==================== E2E Chat & Contacts ==================== */
  function buildConversations() {
    const peers = state.peers || [];
    const contacts = state.contacts || [];
    const peerByAccount = new Map();
    peers.forEach(p => {
      if (p.account_id) peerByAccount.set(p.account_id.toLowerCase(), p);
    });

    const convs = [];
    peers.forEach(p => {
      convs.push({
        target: p.node_id,
        title: p.node_id,
        online: true,
        peer: p,
        account_id: p.account_id || ''
      });
    });
    contacts.forEach(c => {
      const matched = peerByAccount.get((c.account_id || '').toLowerCase());
      if (matched) return;
      convs.push({
        target: c.account_id,
        title: c.alias || (c.account_id.slice(0, 12) + '...'),
        online: false,
        peer: null,
        account_id: c.account_id
      });
    });
    return convs;
  }

  function openChatRoom(target, title) {
    activeChatTarget = target || '';
    inMobileChatRoom = true;
    const peer = (state.peers || []).find(p => p.node_id === activeChatTarget);
    if (peer) selectedNode = peer.node_id;
    switchTab('chat');
    renderChatSection(title);
  }

  function renderChatSection(customTitle) {
    const split = $('chatSplit');
    if (split) {
      split.classList.toggle('in-room', Boolean(inMobileChatRoom && activeChatTarget));
    }

    const convs = buildConversations();
    if (!activeChatTarget && convs.length > 0) {
      activeChatTarget = selectedNode && convs.some(c => c.target === selectedNode)
        ? selectedNode
        : convs[0].target;
    }

    const convList = $('chatConvList');
    if (convList) {
      clearNode(convList);
      if (convs.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = state.caps.contacts_manager
          ? '暂无在线设备或好友，点击右上角「+ 添加好友」输入对方 05... 账号 ID'
          : '暂无在线设备，等待同账号设备上线...';
        convList.appendChild(empty);
      } else {
        const chats = state.chat || [];
        convs.forEach(item => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'list-row' + (item.target === activeChatTarget ? ' active' : '');
          btn.addEventListener('click', () => {
            activeChatTarget = item.target;
            inMobileChatRoom = true;
            if (item.peer) selectedNode = item.peer.node_id;
            renderChatSection(item.title);
          });

          const av = document.createElement('div');
          av.className = 'avatar';
          av.textContent = (item.title[0] || 'P').toUpperCase();

          const body = document.createElement('div');
          body.className = 'row-body';
          const top = document.createElement('div');
          top.className = 'row-top';
          const nm = document.createElement('span');
          nm.className = 'row-name';
          nm.textContent = item.title;
          const proto = item.peer ? formatPeerTransport(item.peer) : { label: '离线等待', cls: 'pill-muted' };
          top.appendChild(nm);
          top.appendChild(makePill(proto.cls, proto.label));

          const lastMsg = [...chats].reverse().find(m => m.from === item.target || m.to === item.target);
          const sub = document.createElement('div');
          sub.className = 'row-sub';
          sub.textContent = lastMsg
            ? lastMsg.text
            : (item.online
              ? (item.peer.direct ? '端到端直连就绪' : '多跳中继就绪')
              : ('ID: ' + String(item.account_id || '').slice(0, 14) + '...'));

          body.appendChild(top);
          body.appendChild(sub);
          btn.appendChild(av);
          btn.appendChild(body);
          convList.appendChild(btn);
        });
      }
    }

    const activeConv = convs.find(c => c.target === activeChatTarget);
    const peer = activeConv && activeConv.peer ? activeConv.peer : (state.peers || []).find(p => p.node_id === activeChatTarget);
    if ($('chatTargetLabel')) {
      $('chatTargetLabel').textContent = customTitle || (activeConv && activeConv.title) || activeChatTarget || '未选择';
    }
    const protoEl = $('chatRoomProto');
    const subEl = $('chatRoomSub');
    if (peer) {
      const tr = formatPeerTransport(peer);
      if (protoEl) {
        protoEl.textContent = tr.label || '在线';
        protoEl.className = 'pill ' + tr.cls;
        protoEl.classList.remove('is-hidden');
      }
      if (subEl) subEl.textContent = peer.direct ? (peer.remote_addr || '端到端直连') : '多跳加密路由';
    } else {
      if (protoEl) protoEl.classList.add('is-hidden');
      if (subEl) subEl.textContent = '端到端加密会话';
    }

    const cb = $('chatBody');
    if (!cb) return;
    const selfId = state.nodeId || state.displayName || '';
    const allMsgs = state.chat || [];
    const filtered = activeChatTarget
      ? allMsgs.filter(m => m.from === activeChatTarget || m.to === activeChatTarget)
      : allMsgs;

    if (filtered.length === lastChatLen && activeChatTarget === lastChatTargetRendered) {
      return;
    }
    lastChatLen = filtered.length;
    lastChatTargetRendered = activeChatTarget;
    clearNode(cb);

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = '所有消息均经由端到端加密传输，发送第一条消息开始对话';
      cb.appendChild(empty);
      return;
    }

    filtered.forEach(m => {
      const isMe = m.from === selfId;
      const row = document.createElement('div');
      row.className = 'bubble-row ' + (isMe ? 'me' : 'other');
      const bubble = document.createElement('div');
      bubble.className = 'bubble';
      bubble.textContent = m.text || '';
      const meta = document.createElement('div');
      meta.className = 'bubble-meta';
      const ts = m.timestamp ? new Date(m.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
      meta.textContent = `${m.from || '?'} → ${m.to || '?'}${ts ? ' · ' + ts : ''}`;
      row.appendChild(bubble);
      row.appendChild(meta);
      cb.appendChild(row);
    });
    cb.scrollTop = cb.scrollHeight;
  }

  async function sendChatMessage() {
    const inp = $('chatInput');
    if (!inp) return;
    const text = (inp.value || '').trim();
    if (!text) return;
    const target = activeChatTarget || selectedNode;
    if (!target) return toast('请先选择聊天对象');
    inp.value = '';
    try {
      await API.sendChat(target, text);
      await refreshState();
    } catch (err) {
      toast('发送失败：' + errMsg(err));
    }
  }

  async function submitAddContact() {
    const accountId = (($('addContactId') && $('addContactId').value) || '').trim();
    const alias = (($('addContactAlias') && $('addContactAlias').value) || '').trim();
    const scope = ($('addContactScope') && $('addContactScope').value) || 'chat';
    if (!accountId) return toast('请粘贴对方的 05... 账号 ID');
    try {
      await API.addContact(accountId, alias, scope);
      closeModal('addContactSheet');
      toast('已添加信任好友');
      await refreshState();
    } catch (err) {
      toast(errMsg(err));
    }
  }

  function renderContactsManager() {
    const box = $('settingsContactsList');
    if (!box) return;
    clearNode(box);
    const contacts = state.contacts || [];
    if (contacts.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted-note no-margin';
      empty.textContent = '暂无保存的外部好友联系人，点击「+ 添加好友」输入对方 05... 账号 ID。';
      box.appendChild(empty);
      return;
    }
    contacts.forEach(c => {
      const row = document.createElement('div');
      row.className = 'contact-row';
      const main = document.createElement('div');
      main.className = 'contact-row-main';
      const title = document.createElement('div');
      title.className = 'contact-row-title';
      title.textContent = `${c.alias || '未命名好友'} (${c.scope || 'chat'})`;
      const idEl = document.createElement('div');
      idEl.className = 'contact-row-id';
      idEl.textContent = c.account_id || '';
      main.appendChild(title);
      main.appendChild(idEl);

      const rmBtn = document.createElement('button');
      rmBtn.type = 'button';
      rmBtn.className = 'btn btn-xs btn-danger';
      rmBtn.textContent = '移除';
      rmBtn.addEventListener('click', async () => {
        try {
          await API.removeContact(c.account_id);
          toast('已移除联系人');
          await refreshState();
        } catch (err) {
          toast('移除失败：' + errMsg(err));
        }
      });
      row.appendChild(main);
      row.appendChild(rmBtn);
      box.appendChild(row);
    });
  }

  /* ==================== Main Render ==================== */
  function renderVpnPanel(peers) {
    if (!state.caps.mobile_vpn) return;
    const vpn = state.vpn || {};
    const isOn = !!(vpn.enabled || vpn.native_active);

    if ($('vpnPowerBtn')) $('vpnPowerBtn').classList.toggle('active', isOn);
    if ($('vpnPowerLabel')) $('vpnPowerLabel').textContent = isOn ? '已保护' : '点击开启';
    if ($('vpnStatusTitle')) {
      $('vpnStatusTitle').textContent = isOn
        ? (vpn.native_active ? '系统级 VPN 隧道运行中' : '用户态隧道已就绪')
        : '系统 VPN 隧道未开启';
    }
    const vip = vpn.virtual_ip || state.virtualIp || '10.24.0.2';
    if ($('vpnStatusSub')) {
      $('vpnStatusSub').textContent = `${vip}/16 · MTU ${vpn.mtu || 1360} · DNS ${vpn.dns || '10.24.0.1'}`;
    }

    const topPill = $('vpnTopPill');
    if (topPill) {
      topPill.textContent = isOn ? 'VPN 已开启' : 'VPN 未开启';
      topPill.className = 'pill ' + (isOn ? 'pill-green' : 'pill-muted');
    }

    const mode = vpn.mode || 'global';
    if ($('modeGlobalBtn')) $('modeGlobalBtn').classList.toggle('active', mode === 'global');
    if ($('modeSplitBtn')) $('modeSplitBtn').classList.toggle('active', mode === 'split');

    if ($('vpnMetricVip')) $('vpnMetricVip').textContent = vip;
    const resolved = vpn.resolved_exit || '';
    const selectedExit = vpn.exit_peer || 'auto';
    if ($('vpnMetricExit')) {
      $('vpnMetricExit').textContent = resolved || (selectedExit === 'auto' ? '等待在线出口' : selectedExit);
    }
    if ($('vpnMetricTraffic')) {
      $('vpnMetricTraffic').textContent = `${formatBytes(vpn.tx_bytes)} / ${formatBytes(vpn.rx_bytes)}`;
    }
    if ($('vpnMetricFlows')) {
      const pkts = Number(vpn.tx_packets || 0) + Number(vpn.rx_packets || 0);
      $('vpnMetricFlows').textContent = `${pkts} 包 · ${vpn.active_flows || 0} 流`;
    }

    const exitBox = $('vpnExitList');
    if (exitBox) {
      clearNode(exitBox);
      const mkOption = (title, sub, val, pillCls, pillText) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'exit-option' + (selectedExit === val ? ' active' : '');
        btn.addEventListener('click', () => selectVpnExitPeer(val));
        const left = document.createElement('div');
        const t = document.createElement('div');
        t.className = 'exit-option-title';
        t.textContent = title;
        const s = document.createElement('div');
        s.className = 'exit-option-sub';
        s.textContent = sub;
        left.appendChild(t);
        left.appendChild(s);
        btn.appendChild(left);
        btn.appendChild(makePill(pillCls, pillText));
        exitBox.appendChild(btn);
      };

      mkOption(
        '自动优选在线设备',
        '优先选择 VisionTCP 直连设备作为加密出口',
        'auto',
        selectedExit === 'auto' ? 'pill-green' : 'pill-muted',
        selectedExit === 'auto' ? '当前' : '选择'
      );

      peers.filter(p => !p.friend).forEach(p => {
        const tr = formatPeerTransport(p);
        const sub = `${p.virtual_ip || ''}${p.remote_addr ? ' · ' + p.remote_addr : ''}`.trim() || (p.os || 'peer');
        mkOption(p.node_id, sub, p.node_id, tr.cls, tr.label || '在线');
      });
    }

    const rootCard = $('vpnRootCard');
    if (rootCard) {
      const showRoot = state.caps.mobile_root_prompt && API.isAndroidNative();
      rootCard.classList.toggle('is-hidden', !showRoot);
      if (showRoot) {
        const badge = $('vpnRootBadge');
        const desc = $('vpnRootDesc');
        const actBtn = $('vpnRootActionBtn');
        const disBtn = $('vpnRootDisableBtn');
        if (state.visionTCPSupported) {
          if (badge) { badge.textContent = 'VisionTCP · Root 已激活'; badge.className = 'pill pill-green'; }
          if (desc) desc.textContent = '后台引擎正以 Root（UID 0）权限运行，已启用原生 VisionTCP 原始套接字与内核 RST 拦截。';
          if (actBtn) actBtn.classList.add('is-hidden');
          if (disBtn) disBtn.classList.remove('is-hidden');
        } else {
          if (badge) { badge.textContent = '普通权限 · Real TCP'; badge.className = 'pill pill-amber'; }
          if (desc) desc.textContent = '当前未授予 Root 权限，自动回退 Real TCP / WebRTC。已 Root 手机点击下方授权即可启用原生 VisionTCP。';
          if (actBtn) actBtn.classList.remove('is-hidden');
          if (disBtn) disBtn.classList.add('is-hidden');
        }
      }
    }
  }

  function render() {
    applyCapabilities();
    const caps = state.caps || {};
    const peers = state.peers || [];

    // Onboarding Layer
    const obLayer = $('onboardingLayer');
    if (obLayer) {
      const showOb = Boolean(caps.account_onboarding && !state.hasAccount);
      obLayer.classList.toggle('is-hidden', !showOb);
      obLayer.setAttribute('aria-hidden', showOb ? 'false' : 'true');
    }

    // Auto prompt Android Root VisionTCP once
    if (!rootPromptAutoChecked && state.hasAccount && caps.mobile_root_prompt && API.isAndroidNative()) {
      rootPromptAutoChecked = true;
      if (!state.visionTCPSupported) {
        let hidden = false;
        try { hidden = localStorage.getItem('aether_hide_root_prompt') === '1'; } catch (_) {}
        if (!hidden) {
          setTimeout(() => openModal('rootPromptSheet'), 450);
        }
      }
    }

    if (!selectedNode && peers.length > 0) {
      selectedNode = peers[0].node_id;
    } else if (selectedNode && peers.length > 0 && !peers.some(p => p.node_id === selectedNode)) {
      selectedNode = peers[0].node_id;
    }

    // Brand & Topbar
    const dot = $('dot');
    if (dot) dot.className = 'logo-dot' + (state.connected ? ' online' : '');
    const onlineDot = $('onlineDot');
    if (onlineDot) onlineDot.className = 'logo-dot' + (state.connected ? ' online' : '');
    if ($('onlineStatusText')) {
      $('onlineStatusText').textContent = state.statusText || (state.connected ? '已加密在线' : '离线');
    }

    const displayName = state.displayName || state.nodeId || (state.profile === 'mobile' ? 'AetherPhone' : '未连接');
    if ($('selfName')) {
      $('selfName').textContent = state.connected ? ((state.nodeId || displayName) + ' · 在线') : '未连接';
    }
    if ($('mobileAvatarBtn')) {
      $('mobileAvatarBtn').textContent = (displayName[0] || 'A').toUpperCase();
    }

    [ $('connBtn'), $('connBtnTopNarrow') ].forEach(btn => {
      if (!btn) return;
      btn.textContent = state.connected ? '断开' : '连接';
      btn.className = btn.id === 'connBtn'
        ? ('btn btn-sm ' + (state.connected ? 'btn-danger' : 'btn-primary'))
        : ('btn btn-sm narrow-only desktop-profile-only ' + (state.connected ? 'btn-danger' : 'btn-primary'));
    });

    if ($('peerCount')) $('peerCount').textContent = String(peers.length);
    if ($('peerCountTopPill')) $('peerCountTopPill').textContent = peers.length + ' 台在线';

    const vipTop = $('topbarVipPill');
    if (vipTop) {
      if (state.virtualIp) {
        vipTop.textContent = state.virtualIp;
        vipTop.classList.remove('is-hidden');
      } else {
        vipTop.classList.add('is-hidden');
      }
    }

    const accTop = $('topbarAccountPill');
    if (accTop) {
      if (state.accountId) {
        accTop.textContent = state.accountId.slice(0, 8) + '…' + state.accountId.slice(-4);
        accTop.classList.remove('is-hidden');
      } else {
        accTop.classList.add('is-hidden');
      }
    }

    const trBadge = $('transportBadge');
    if (trBadge) {
      trBadge.textContent = state.visionTCPSupported ? 'VisionTCP 就绪' : 'Real TCP';
      trBadge.className = 'pill ' + (state.visionTCPSupported ? 'pill-green' : 'pill-amber');
    }

    // Desktop Banners & Service Buttons
    const upgBanner = $('daemonUpgradeBanner');
    if (upgBanner) {
      let dismissed = false;
      try {
        const curKey = state.backendBuildHash ? String(state.backendBuildHash) : 'legacy';
        dismissed = localStorage.getItem('aether_dismissed_upgrade_hash') === curKey;
      } catch (_) {}
      upgBanner.classList.toggle('is-hidden', !(caps.daemon_service && state.backendUpgradeNeeded && !dismissed));
    }

    const ftBanner = $('visiontcpBanner');
    const ftHint = $('visiontcpHintText');
    if (ftBanner && ftHint) {
      if (caps.daemon_service && !state.visionTCPSupported && state.visionTCPHint) {
        ftHint.textContent = state.visionTCPHint;
        ftBanner.classList.remove('is-hidden');
      } else {
        ftBanner.classList.add('is-hidden');
      }
    }

    const instBtn = $('installDaemonBtn');
    if (instBtn) {
      instBtn.classList.toggle('is-hidden', !(state.service && state.service.supported && !state.visionTCPSupported));
    }
    const advCard = $('advancedDesktopCard');
    if (advCard) {
      advCard.classList.toggle('is-hidden', !(caps.daemon_service && state.service && state.service.supported));
    }
    const replayBtn = $('replayDockBtn');
    if (replayBtn) {
      const isMac = navigator.platform && navigator.platform.indexOf('Mac') >= 0;
      replayBtn.classList.toggle('is-hidden', !(caps.dock_replay && isMac));
    }
    const instSettingsBtn = $('installDaemonSettingsBtn');
    if (instSettingsBtn) {
      const supported = Boolean(state.service && state.service.supported);
      const installed = Boolean(state.service && state.service.installed);
      instSettingsBtn.classList.toggle('is-hidden', !supported);
      if (!instSettingsBtn.disabled) {
        instSettingsBtn.textContent = installed
          ? (state.backendUpgradeNeeded ? '升级后台服务（需更新）' : '重装/升级后台服务')
          : '一次授权后台服务';
      }
    }
    const uninstBtn = $('uninstallDaemonBtn');
    if (uninstBtn) {
      uninstBtn.classList.toggle('is-hidden', !(state.service && state.service.installed));
    }

    // Sidebar Peer List
    const list = $('peerList');
    if (list) {
      clearNode(list);
      peers.forEach(p => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'peer-card' + (p.node_id === selectedNode ? ' active' : '');
        btn.addEventListener('click', () => selectPeer(p.node_id));

        const top = document.createElement('div');
        top.className = 'peer-top';
        const nm = document.createElement('span');
        nm.className = 'peer-name';
        nm.textContent = p.node_id;
        top.appendChild(nm);
        top.appendChild(makePill(p.direct ? 'pill-green' : (p.hops > 0 ? 'pill-amber' : 'pill-muted'), formatHopText(p)));

        const meta = document.createElement('div');
        meta.className = 'peer-meta';
        const osSpan = document.createElement('span');
        osSpan.textContent = (p.os || '?') + '/' + (p.arch || '?');
        meta.appendChild(osSpan);

        const proto = formatPeerTransport(p);
        if (proto.label) meta.appendChild(makePill(proto.cls, proto.label, p.remote_addr || ''));
        if (p.virtual_ip) {
          const vip = document.createElement('span');
          vip.className = 'peer-vip-tag';
          vip.textContent = p.virtual_ip;
          meta.appendChild(vip);
        }
        if (p.friend) {
          meta.appendChild(makePill(p.scope === 'control' ? 'pill-amber' : 'pill-muted', p.scope === 'control' ? '单向受控' : ('好友:' + (p.scope || 'chat'))));
        } else {
          meta.appendChild(makePill('pill-blue', '自有'));
        }

        btn.appendChild(top);
        btn.appendChild(meta);
        list.appendChild(btn);
      });
    }

    // Selected Target Info
    const selPeer = peers.find(p => p.node_id === selectedNode) || null;
    if ($('selTarget')) $('selTarget').textContent = selectedNode || '未选择设备';
    if ($('ptyTargetName')) $('ptyTargetName').textContent = selectedNode || '未选择';
    if ($('desktopTargetName')) $('desktopTargetName').textContent = selectedNode || '未选择';
    if ($('quickCmdTargetLabel')) $('quickCmdTargetLabel').textContent = selectedNode || '未选择';

    const selRoute = $('selRoute');
    const selProto = $('selProto');
    if (selRoute) {
      if (selPeer) {
        selRoute.textContent = selPeer.direct
          ? (selPeer.lan ? '局域网直连' : '直连 P2P')
          : (selPeer.route && selPeer.route.length ? selPeer.route.join(' → ') : '多跳中继');
        selRoute.className = 'pill ' + (selPeer.direct ? 'pill-green' : 'pill-amber');
      } else {
        selRoute.textContent = '';
        selRoute.className = 'pill pill-muted';
      }
    }
    if (selProto) {
      if (selPeer) {
        const sp = formatPeerTransport(selPeer);
        if (sp.label) {
          selProto.textContent = sp.label;
          selProto.className = 'pill ' + sp.cls;
          selProto.title = selPeer.remote_addr ? ('对端地址: ' + selPeer.remote_addr) : '';
          selProto.classList.remove('is-hidden');
        } else {
          selProto.classList.add('is-hidden');
        }
      } else {
        selProto.classList.add('is-hidden');
      }
    }

    // Desktop Overview KPIs
    if ($('kpiConn')) $('kpiConn').textContent = state.connected ? ('在线 · ' + peers.length + ' 台设备') : '离线';
    if ($('kpiStatus')) {
      $('kpiStatus').textContent = (state.statusText || '') + (state.virtualIp ? (' · 本机虚拟IP ' + state.virtualIp) : '');
    }
    if ($('agentListenCode')) $('agentListenCode').textContent = state.agentListen || '127.0.0.1:10808';
    if ($('kpiTarget')) $('kpiTarget').textContent = selectedNode || '—';
    if ($('kpiTargetSub')) {
      $('kpiTargetSub').textContent = selPeer
        ? ((selPeer.os || '') + '/' + (selPeer.arch || '') + ' · 魔法域名 ' + selPeer.node_id + '.mesh')
        : '点击设备列表或拓扑即可切换目标';
    }
    const protoEl = $('kpiTargetProto');
    if (protoEl) {
      clearNode(protoEl);
      if (selPeer) {
        const sp = formatPeerTransport(selPeer);
        if (sp.label) {
          protoEl.appendChild(document.createTextNode('连接协议：'));
          protoEl.appendChild(makePill(sp.cls, sp.label));
          if (selPeer.remote_addr) {
            const ep = document.createElement('span');
            ep.className = 'mono';
            ep.textContent = selPeer.remote_addr;
            protoEl.appendChild(ep);
          }
        }
      }
    }
    const vipEl = $('kpiTargetVIP');
    if (vipEl) {
      clearNode(vipEl);
      if (selPeer && selPeer.virtual_ip) {
        vipEl.appendChild(document.createTextNode('虚拟 IP：'));
        const code = document.createElement('code');
        code.className = 'mono text-blue';
        code.textContent = selPeer.virtual_ip;
        const cpBtn = document.createElement('button');
        cpBtn.type = 'button';
        cpBtn.className = 'btn btn-xs btn-ghost';
        cpBtn.textContent = '复制';
        cpBtn.addEventListener('click', () => copyText(selPeer.virtual_ip));
        vipEl.appendChild(code);
        vipEl.appendChild(cpBtn);
      }
    }

    // Desktop TUN & Agent controls
    const tunBadge = $('tunBadge');
    const tunBtn = $('tunTopBtn');
    if (tunBadge && tunBtn) {
      if (state.tunActive) {
        tunBadge.textContent = (state.tunIface || 'TUN') + ' 运行中';
        tunBadge.className = 'pill pill-green';
        tunBtn.textContent = '关闭网卡';
      } else {
        tunBadge.textContent = 'TUN 未开';
        tunBadge.className = 'pill pill-muted';
        tunBtn.textContent = '开启网卡';
      }
    }
    const agentBadge = $('agentBadge');
    const agentBtn = $('agentTopBtn');
    if (agentBadge && agentBtn) {
      if (state.agentActive) {
        const ex = state.agentExit || '直连';
        agentBadge.textContent = 'Agent: ' + ex;
        agentBadge.className = 'pill pill-green';
        agentBtn.textContent = '停止Agent';
        if ($('kpiAgent')) $('kpiAgent').textContent = '运行中 → ' + ex;
      } else {
        agentBadge.textContent = 'Agent未开';
        agentBadge.className = 'pill pill-muted';
        agentBtn.textContent = '开启Agent';
        if ($('kpiAgent')) $('kpiAgent').textContent = '已停止';
      }
    }

    const eg = $('exitGrid');
    if (eg) {
      clearNode(eg);
      const mkChip = (label, val) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'exit-chip' + ((state.agentExit || '') === val ? ' active' : '');
        b.textContent = label;
        b.addEventListener('click', () => setDesktopExit(val));
        eg.appendChild(b);
      };
      mkChip('直连 (仅 *.mesh 走 Mesh)', '');
      peers.forEach(p => mkChip(p.node_id + (p.os ? ' (' + p.os + ')' : ''), p.node_id));
    }

    // Mobile VPN Panel
    renderVpnPanel(peers);

    // Topology Metrics & Device Cards & Termux Quick Card
    if ($('topoTotalCount')) $('topoTotalCount').textContent = String(peers.length);
    if ($('topoDirectCount')) $('topoDirectCount').textContent = String(peers.filter(p => p.direct).length);
    if ($('topoRelayCount')) $('topoRelayCount').textContent = String(peers.filter(p => !p.direct).length);
    if ($('topoSelfVIP')) $('topoSelfVIP').textContent = state.virtualIp || (state.connected ? '未分配' : '未连接');

    if (caps.bootstrap_seeds && !bootstrapSynced && Array.isArray(state.bootstrapAddrs)) {
      const val = state.bootstrapAddrs.join(', ');
      if ($('bootstrapAddrInput') && !$('bootstrapAddrInput').value) $('bootstrapAddrInput').value = val;
      if ($('settingsBootstrapInput') && !$('settingsBootstrapInput').value) $('settingsBootstrapInput').value = val;
      bootstrapSynced = true;
    }

    if (caps.termux_wizard) {
      const tx = state.termux || {};
      const txBadge = $('termuxQuickBadge');
      if (txBadge) {
        if (tx.mode === 'ssh') {
          txBadge.textContent = 'Termux SSH 已直连';
          txBadge.className = 'pill pill-green';
        } else if (tx.mode === 'root_su') {
          txBadge.textContent = 'Termux Root 直连';
          txBadge.className = 'pill pill-green';
        } else {
          txBadge.textContent = '待配置 Termux · 系统 sh';
          txBadge.className = 'pill pill-amber';
        }
      }
      if ($('termuxQuickDesc')) {
        $('termuxQuickDesc').textContent = `桌面端远程终端接入本手机或手机本地打开终端时，将优先直连本机 Termux（${tx.host_port || '127.0.0.1:8022'}）。`;
      }
    }

    renderDeviceCards(peers);
    if (currentTab === 'topology') {
      ensureTopology();
      if (topoCtrl) topoCtrl.update(state);
      renderTopologyDetail();
    }

    // Terminal & Remote Desktop target selectors
    syncTerminalTargetSelect();
    syncDesktopHub();

    // Chat & Contacts
    renderChatSection();
    renderContactsManager();

    // Account & Settings
    if ($('accountNameLabel')) $('accountNameLabel').textContent = displayName;
    if ($('accountVipLabel')) $('accountVipLabel').textContent = state.virtualIp ? ('虚拟 IP · ' + state.virtualIp) : '';
    if ($('sessionIdBox') && state.accountId) $('sessionIdBox').value = state.accountId;
    renderIdenticon($('accountIdenticon'), state.accountId);
    if (!profileNameSynced && state.displayName && $('profileNameInput')) {
      $('profileNameInput').value = state.displayName;
      profileNameSynced = true;
    }

    if (!settingsLoaded && state.config) {
      settingsLoaded = true;
      const cfg = state.config;
      if ($('cfgKey')) {
        $('cfgKey').value = cfg.user_key || '';
        if (cfg.has_user_key) $('cfgKey').placeholder = '已配置密钥（保持 *** 不变）';
      }
      if ($('cfgName')) $('cfgName').value = cfg.node_name || '';
      if ($('cfgTrust')) {
        $('cfgTrust').value = cfg.trust_raw || '';
        if (cfg.has_trust_raw) $('cfgTrust').placeholder = '已配置受控密钥（保持 *** 不变）';
      }
      if ($('cfgSignals')) $('cfgSignals').value = cfg.signal_urls || '';
      if ($('cfgAgentListen')) $('cfgAgentListen').value = cfg.agent_listen || '127.0.0.1:10808';
      if ($('cfgDisableLAN')) $('cfgDisableLAN').checked = Boolean(cfg.disable_lan);
      if ($('cfgHideRelay')) $('cfgHideRelay').checked = Boolean(cfg.hide_relay);
    }
  }

  async function refreshState() {
    if (refreshInFlight || !API) return;
    refreshInFlight = true;
    try {
      state = await API.fetchState();
      render();
    } catch (_) {
    } finally {
      refreshInFlight = false;
    }
  }

  /* ==================== Native Hooks ==================== */
  window.onNativeVpnEvent = function (ev) {
    if (ev && ev.message) toast(ev.message);
    refreshState();
  };

  window.aetherRunAutoSetupVpn = async function (deviceName) {
    await refreshState();
    if (!state.hasAccount && state.caps.account_onboarding) {
      const name = deviceName || (API.isIOSNative() ? 'AetherPhone-iOS' : 'AetherPhone-Android');
      try {
        await API.createAccount(name, { connect: true });
        await refreshState();
      } catch (_) {}
    }
    switchTab('overview');
    const vpn = state.vpn || {};
    if (!(vpn.enabled || vpn.native_active)) {
      await toggleSystemVpn();
    }
    await runVpnProbe();
    await refreshState();
  };

  window.handleAndroidBack = function () {
    if (desktopCtrl && desktopCtrl.handleBack()) {
      return true;
    }
    const sheets = ['rootPromptSheet', 'termuxSetupSheet', 'addContactSheet', 'deviceToolSheet'];
    for (let i = 0; i < sheets.length; i++) {
      const el = $(sheets[i]);
      if (el && el.classList.contains('open')) {
        if (sheets[i] === 'rootPromptSheet') dismissRootPrompt(false);
        else closeModal(sheets[i]);
        return true;
      }
    }
    const obLayer = $('onboardingLayer');
    if (obLayer && !obLayer.classList.contains('is-hidden')) {
      const onCreate = $('onboard-create') && $('onboard-create').classList.contains('active');
      const onImport = $('onboard-import') && $('onboard-import').classList.contains('active');
      if (onCreate || onImport) {
        openOnboardScreen('onboard-welcome');
        return true;
      }
      return false;
    }
    if (currentTab === 'chat' && inMobileChatRoom) {
      inMobileChatRoom = false;
      renderChatSection();
      return true;
    }
    if (currentTab !== 'overview') {
      switchTab('overview');
      return true;
    }
    return false;
  };

  /* ==================== Event Binding ==================== */
  function bindEvents() {
    // Onboarding
    if ($('btnStartCreate')) $('btnStartCreate').addEventListener('click', startCreateAccount);
    if ($('btnStartImport')) $('btnStartImport').addEventListener('click', () => openOnboardScreen('onboard-import'));
    if ($('btnBackFromCreate')) $('btnBackFromCreate').addEventListener('click', () => openOnboardScreen('onboard-welcome'));
    if ($('btnBackFromImport')) $('btnBackFromImport').addEventListener('click', () => openOnboardScreen('onboard-welcome'));
    if ($('btnCopyNewAccountId')) $('btnCopyNewAccountId').addEventListener('click', () => copyText(pendingCreated.account_id));
    if ($('btnRegenAccount')) $('btnRegenAccount').addEventListener('click', regeneratePendingAccount);
    if ($('btnCopyNewMnemonic')) $('btnCopyNewMnemonic').addEventListener('click', () => copyText(pendingCreated.mnemonic));
    if ($('btnConfirmCreate')) $('btnConfirmCreate').addEventListener('click', finishCreateAccount);
    if ($('importPhraseInput')) $('importPhraseInput').addEventListener('input', onImportPhraseInput);
    if ($('btnConfirmImport')) $('btnConfirmImport').addEventListener('click', submitOnboardImport);

    // Sidebar & Topbar Navigation
    document.querySelectorAll('#sidebarNav .nav-btn').forEach(btn => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });
    document.querySelectorAll('#bottomNav .bottom-nav-item').forEach(btn => {
      btn.addEventListener('click', () => {
        const mtab = btn.getAttribute('data-mobile-tab');
        if (mtab === 'chat-settings') {
          switchTab(lastChatSettingsTab === 'settings' || !state.caps.chat ? 'settings' : 'chat');
        } else {
          switchTab(mtab);
        }
      });
    });
    document.querySelectorAll('.chat-settings-switch .subswitch-btn').forEach(btn => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-cs-tab')));
    });

    if ($('mobileAvatarBtn')) $('mobileAvatarBtn').addEventListener('click', () => switchTab('settings'));
    if ($('topbarAccountPill')) $('topbarAccountPill').addEventListener('click', () => copyText(state.accountId));
    if ($('brandBreakoutWrap')) $('brandBreakoutWrap').addEventListener('click', replayDockBreakout);
    if ($('dockReplayTopBtn')) $('dockReplayTopBtn').addEventListener('click', replayDockBreakout);
    if ($('replayDockBtn')) $('replayDockBtn').addEventListener('click', replayDockBreakout);

    if ($('connBtn')) $('connBtn').addEventListener('click', toggleConnect);
    if ($('connBtnTopNarrow')) $('connBtnTopNarrow').addEventListener('click', toggleConnect);
    if ($('tunTopBtn')) $('tunTopBtn').addEventListener('click', toggleTUNQuick);
    if ($('agentTopBtn')) $('agentTopBtn').addEventListener('click', toggleAgentQuick);

    // Desktop Banners & Overview Actions
    if ($('upgradeDaemonBannerBtn')) $('upgradeDaemonBannerBtn').addEventListener('click', upgradeDaemonService);
    if ($('dismissUpgradeBannerBtn')) $('dismissUpgradeBannerBtn').addEventListener('click', dismissUpgradeBanner);
    if ($('installDaemonBtn')) $('installDaemonBtn').addEventListener('click', installDaemonService);
    if ($('copySudoBtn')) $('copySudoBtn').addEventListener('click', copySudoVisionTCP);
    if ($('btnCopyAgentAddr')) $('btnCopyAgentAddr').addEventListener('click', () => copyText(state.agentListen || '127.0.0.1:10808'));
    if ($('btnQuickConsole')) $('btnQuickConsole').addEventListener('click', () => openInteractiveTerminal(selectedNode));
    if ($('btnQuickSysinfo')) $('btnQuickSysinfo').addEventListener('click', () => runSysInfoTo(selectedNode, $('sysinfoBox')));
    if ($('btnQuickChat')) $('btnQuickChat').addEventListener('click', () => openChatRoom(selectedNode, selectedNode));
    if ($('btnQuickDesktop')) $('btnQuickDesktop').addEventListener('click', () => openRemoteDesktop(selectedNode, { viewOnly: false }));
    if ($('overviewMnemonicBtn')) $('overviewMnemonicBtn').addEventListener('click', toggleOverviewMnemonic);
    if ($('btnHideOverviewMnemonic')) $('btnHideOverviewMnemonic').addEventListener('click', hideMnemonicPanels);
    if ($('btnCopyOverviewMnemonic')) $('btnCopyOverviewMnemonic').addEventListener('click', () => copyText(cachedMnemonic));
    if ($('btnCopyOverviewAccountId')) $('btnCopyOverviewAccountId').addEventListener('click', () => copyText(state.accountId));
    if ($('btnCopyRouterAddr')) $('btnCopyRouterAddr').addEventListener('click', () => copyText('http://192.168.1.1'));
    if ($('btnCopyMeshHost')) {
      $('btnCopyMeshHost').addEventListener('click', () => {
        if (!selectedNode) return toast('请先选择设备');
        copyText(selectedNode + '.mesh');
      });
    }

    // Mobile VPN Controls
    if ($('vpnPowerBtn')) $('vpnPowerBtn').addEventListener('click', toggleSystemVpn);
    if ($('modeGlobalBtn')) $('modeGlobalBtn').addEventListener('click', () => selectVpnMode('global'));
    if ($('modeSplitBtn')) $('modeSplitBtn').addEventListener('click', () => selectVpnMode('split'));
    if ($('btnVpnProbe')) $('btnVpnProbe').addEventListener('click', runVpnProbe);
    if ($('vpnRootActionBtn')) $('vpnRootActionBtn').addEventListener('click', requestAndroidRootVisionTCP);
    if ($('vpnRootDisableBtn')) $('vpnRootDisableBtn').addEventListener('click', disableAndroidRootVisionTCP);

    // Topology & Devices
    if ($('btnTopoModeSplit')) $('btnTopoModeSplit').addEventListener('click', () => setTopoViewMode('split'));
    if ($('btnTopoModeGraph')) $('btnTopoModeGraph').addEventListener('click', () => setTopoViewMode('graph'));
    if ($('btnTopoModeList')) $('btnTopoModeList').addEventListener('click', () => setTopoViewMode('list'));
    if ($('btnResetTopoLayout')) {
      $('btnResetTopoLayout').addEventListener('click', () => {
        if (topoCtrl && typeof topoCtrl.resetLayout === 'function') {
          topoCtrl.resetLayout();
          toast('已重置网络拓扑布局');
        }
      });
    }
    if ($('btnSaveBootstrap')) {
      $('btnSaveBootstrap').addEventListener('click', () => saveAndDialBootstrap($('bootstrapAddrInput') && $('bootstrapAddrInput').value));
    }
    if ($('btnOpenLocalTerm')) $('btnOpenLocalTerm').addEventListener('click', () => openInteractiveTerminal('local'));
    if ($('btnOpenTermuxSetup')) $('btnOpenTermuxSetup').addEventListener('click', openTermuxSetupSheet);

    // Console & Quick Exec
    if ($('btnSwitchSubTerminal')) $('btnSwitchSubTerminal').addEventListener('click', () => switchTab('console'));
    if ($('btnSwitchSubDesktop')) $('btnSwitchSubDesktop').addEventListener('click', () => switchTab('desktop'));
    if ($('btnSwitchBackToTerminal')) $('btnSwitchBackToTerminal').addEventListener('click', () => switchTab('console'));
    if ($('btnSwitchStayDesktop')) $('btnSwitchStayDesktop').addEventListener('click', () => switchTab('desktop'));

    if ($('ptyTargetSelect')) {
      $('ptyTargetSelect').addEventListener('change', () => {
        const val = $('ptyTargetSelect').value;
        if (val && val !== 'local') {
          selectedNode = val;
          syncAndAutoAttach(val);
        }
      });
    }
    if ($('btnOpenNewPTY')) $('btnOpenNewPTY').addEventListener('click', () => openInteractiveTerminal());
    if ($('btnOpenTermuxWizardFromConsole')) $('btnOpenTermuxWizardFromConsole').addEventListener('click', openTermuxSetupSheet);
    if ($('btnReconnectPTY')) {
      $('btnReconnectPTY').addEventListener('click', () => {
        const pid = (termCtrl && typeof termCtrl.activePtyId === 'function' && termCtrl.activePtyId()) || termActivePtyId;
        if (termCtrl && state.caps.terminal_ws && pid) {
          termCtrl.attach(($('ptyTargetSelect') && $('ptyTargetSelect').value) || selectedNode, pid)
            .then(() => {
              renderPTYTabs();
              toast('已恢复终端会话并回放历史输出');
            })
            .catch(err => toast('重连失败：' + errMsg(err)));
        } else {
          openInteractiveTerminal();
        }
      });
    }
    if ($('btnClearPTY')) {
      $('btnClearPTY').addEventListener('click', () => {
        if (termCtrl && typeof termCtrl.clear === 'function') termCtrl.clear();
        else if (termCtrl) termCtrl.sendCtrl('ctrl+l');
      });
    }
    if ($('btnClosePTY')) {
      $('btnClosePTY').addEventListener('click', () => {
        if (termCtrl) termCtrl.close();
      });
    }

    document.querySelectorAll('#termTouchKeys .term-key-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!termCtrl || !termCtrl.isOpen()) return toast('终端尚未连接');
        const ctrl = btn.getAttribute('data-ctrl');
        const txt = btn.getAttribute('data-text');
        if (ctrl) termCtrl.sendCtrl(ctrl);
        else if (txt) termCtrl.sendText(txt);
      });
    });

    const sendLine = () => {
      const inp = $('termCmdInput');
      if (!inp) return;
      if (!termCtrl || !termCtrl.isOpen()) return toast('请先点击「+ 新建终端」建立会话');
      const line = inp.value || '';
      inp.value = '';
      termCtrl.sendText(line + '\n');
    };
    if ($('btnSendTermLine')) $('btnSendTermLine').addEventListener('click', sendLine);
    if ($('termCmdInput')) {
      $('termCmdInput').addEventListener('keydown', ev => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          sendLine();
        }
      });
    }

    if ($('btnRunQuickSysinfo')) $('btnRunQuickSysinfo').addEventListener('click', () => runSysInfoTo(selectedNode, $('quickCmdOutput')));
    if ($('btnRunQuickExec')) {
      $('btnRunQuickExec').addEventListener('click', () => runExecTo(selectedNode, $('quickExecCmd') && $('quickExecCmd').value, $('quickCmdOutput')));
    }
    if ($('quickExecCmd')) {
      $('quickExecCmd').addEventListener('keydown', ev => {
        if (ev.key === 'Enter') runExecTo(selectedNode, $('quickExecCmd').value, $('quickCmdOutput'));
      });
    }

    // Appearance Theme & Language Controls
    const cycleTheme = () => {
      const order = ['auto', 'light', 'dark'];
      const next = order[(order.indexOf(themeMode) + 1) % order.length];
      applyTheme(next, true);
      toast(tr('pref_theme') + ': ' + tr('theme_' + next));
    };
    if ($('topbarThemeBtn')) $('topbarThemeBtn').addEventListener('click', cycleTheme);
    if ($('topbarLangBtn')) {
      $('topbarLangBtn').addEventListener('click', () => {
        applyLanguage(uiLang === 'zh' ? 'en' : 'zh', true);
        render();
      });
    }
    document.querySelectorAll('#themeModeGroup [data-theme-opt]').forEach(btn => {
      btn.addEventListener('click', () => applyTheme(btn.getAttribute('data-theme-opt'), true));
    });
    document.querySelectorAll('#langModeGroup [data-lang-opt]').forEach(btn => {
      btn.addEventListener('click', () => {
        applyLanguage(btn.getAttribute('data-lang-opt'), true);
        render();
      });
    });
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        const mq = window.matchMedia('(prefers-color-scheme: dark)');
        if (mq && typeof mq.addEventListener === 'function') {
          mq.addEventListener('change', () => {
            if (themeMode === 'auto') applyTheme('auto', false);
          });
        }
      } catch (_) {}
    }

    // Remote Desktop Hub
    if ($('desktopTargetSelect')) {
      $('desktopTargetSelect').addEventListener('change', () => {
        const val = $('desktopTargetSelect').value;
        if (val) selectPeer(val);
      });
    }
    if ($('desktopToggleBtn')) $('desktopToggleBtn').addEventListener('click', () => openRemoteDesktop(null, { viewOnly: false }));
    if ($('desktopViewOnlyBtn')) $('desktopViewOnlyBtn').addEventListener('click', () => openRemoteDesktop(null, { viewOnly: true }));
    if ($('desktopOpenFilesBtn')) $('desktopOpenFilesBtn').addEventListener('click', () => openFileTransfer());
    if ($('desktopFullscreenBtn')) {
      $('desktopFullscreenBtn').addEventListener('click', () => openRemoteDesktop(null, { viewOnly: false }));
    }

    // Chat & Contacts
    if ($('chatBackToListBtn')) {
      $('chatBackToListBtn').addEventListener('click', () => {
        inMobileChatRoom = false;
        renderChatSection();
      });
    }
    if ($('btnSendChat')) $('btnSendChat').addEventListener('click', sendChatMessage);
    if ($('chatInput')) {
      $('chatInput').addEventListener('keydown', ev => {
        if (ev.key === 'Enter') sendChatMessage();
      });
    }
    const openAddSheet = () => {
      if ($('addContactId')) $('addContactId').value = '';
      if ($('addContactAlias')) $('addContactAlias').value = '';
      openModal('addContactSheet');
    };
    if ($('btnOpenAddContact')) $('btnOpenAddContact').addEventListener('click', openAddSheet);
    if ($('btnAddContactFromSettings')) $('btnAddContactFromSettings').addEventListener('click', openAddSheet);
    if ($('btnSubmitAddContact')) $('btnSubmitAddContact').addEventListener('click', submitAddContact);

    // Settings
    if ($('btnSaveProfileName')) $('btnSaveProfileName').addEventListener('click', saveProfileDisplayName);
    if ($('btnCopyAccountId')) $('btnCopyAccountId').addEventListener('click', () => copyText(($('sessionIdBox') && $('sessionIdBox').value) || state.accountId));
    if ($('btnShareAccountId')) {
      $('btnShareAccountId').addEventListener('click', () => {
        const id = ($('sessionIdBox') && $('sessionIdBox').value) || state.accountId;
        if (!id) return toast('当前暂无账号 ID');
        if (API && typeof API.nativeShareText === 'function') {
          API.nativeShareText(id);
        } else {
          copyText(id);
        }
      });
    }
    if ($('revealMnemonicBtn')) $('revealMnemonicBtn').addEventListener('click', toggleSettingsMnemonic);
    if ($('btnHideMnemonic')) $('btnHideMnemonic').addEventListener('click', hideMnemonicPanels);
    if ($('btnCopyMnemonic')) {
      $('btnCopyMnemonic').addEventListener('click', () => {
        if (!cachedMnemonic) return toast('请先点击查看本机助记词');
        copyText(cachedMnemonic);
      });
    }
    if ($('btnToggleImportMnemonic')) {
      $('btnToggleImportMnemonic').addEventListener('click', () => {
        if ($('mnemonicImportBox')) $('mnemonicImportBox').classList.toggle('is-hidden');
      });
    }
    if ($('btnCancelImportMnemonic')) {
      $('btnCancelImportMnemonic').addEventListener('click', () => {
        if ($('mnemonicImportBox')) $('mnemonicImportBox').classList.add('is-hidden');
      });
    }
    if ($('btnSubmitImportMnemonic')) $('btnSubmitImportMnemonic').addEventListener('click', submitSettingsImport);
    if ($('btnCreateAccountId')) $('btnCreateAccountId').addEventListener('click', createNewAccountFromSettings);
    if ($('btnLogoutAccount')) $('btnLogoutAccount').addEventListener('click', handleLogoutAccount);

    if ($('btnSettingsBootstrapSave')) {
      $('btnSettingsBootstrapSave').addEventListener('click', () => saveAndDialBootstrap($('settingsBootstrapInput') && $('settingsBootstrapInput').value));
    }
    if ($('btnSettingsTermuxWizard')) $('btnSettingsTermuxWizard').addEventListener('click', openTermuxSetupSheet);

    if ($('btnToggleKeyVis')) {
      $('btnToggleKeyVis').addEventListener('click', () => {
        const el = $('cfgKey');
        if (el) el.type = el.type === 'password' ? 'text' : 'password';
      });
    }
    if ($('btnCopyUserKey')) {
      $('btnCopyUserKey').addEventListener('click', () => {
        const val = ($('cfgKey') && $('cfgKey').value) || '';
        if (!val || val === '***') return toast('密钥已隐藏，无法直接复制');
        copyText(val);
      });
    }
    if ($('btnSaveAndReconnect')) $('btnSaveAndReconnect').addEventListener('click', saveAndReconnect);

    if ($('installDaemonSettingsBtn')) {
      $('installDaemonSettingsBtn').addEventListener('click', () => {
        if (state.service && state.service.installed) upgradeDaemonService();
        else installDaemonService();
      });
    }
    if ($('uninstallDaemonBtn')) $('uninstallDaemonBtn').addEventListener('click', uninstallDaemonService);

    // Modals Backdrop & Sheet Actions
    document.querySelectorAll('.modal-backdrop').forEach(bd => {
      if (bd.id === 'uuFileModal' || bd.id === 'uuConfirmModal') return;
      bd.addEventListener('click', ev => {
        if (ev.target === bd) {
          if (bd.id === 'rootPromptSheet') dismissRootPrompt(false);
          else closeModal(bd.id);
        }
      });
    });

    if ($('btnGrantRootNow')) $('btnGrantRootNow').addEventListener('click', requestAndroidRootVisionTCP);
    if ($('btnDismissRootPrompt')) $('btnDismissRootPrompt').addEventListener('click', () => dismissRootPrompt(true));

    if ($('btnCopyOpenTermux')) $('btnCopyOpenTermux').addEventListener('click', copyAndOpenTermux);
    if ($('btnWakeTermux')) $('btnWakeTermux').addEventListener('click', wakeTermuxService);
    if ($('btnSaveTermux')) $('btnSaveTermux').addEventListener('click', saveTermuxSettings);
    if ($('btnOpenTermuxFromSheet')) {
      $('btnOpenTermuxFromSheet').addEventListener('click', () => {
        closeModal('termuxSetupSheet');
        openInteractiveTerminal('local');
      });
    }

    if ($('btnToolTerminal')) {
      $('btnToolTerminal').addEventListener('click', () => {
        closeModal('deviceToolSheet');
        if (activeToolTarget) openInteractiveTerminal(activeToolTarget);
      });
    }
    if ($('btnToolChat')) {
      $('btnToolChat').addEventListener('click', () => {
        closeModal('deviceToolSheet');
        if (activeToolTarget) openChatRoom(activeToolTarget, activeToolTarget);
      });
    }
    if ($('btnToolDesktop')) {
      $('btnToolDesktop').addEventListener('click', () => {
        closeModal('deviceToolSheet');
        if (activeToolTarget) openRemoteDesktop(activeToolTarget, { viewOnly: false });
      });
    }
    if ($('btnToolViewOnly')) {
      $('btnToolViewOnly').addEventListener('click', () => {
        closeModal('deviceToolSheet');
        if (activeToolTarget) openRemoteDesktop(activeToolTarget, { viewOnly: true });
      });
    }
    if ($('btnToolFiles')) {
      $('btnToolFiles').addEventListener('click', () => {
        closeModal('deviceToolSheet');
        if (activeToolTarget) openFileTransfer(activeToolTarget);
      });
    }
    if ($('btnToolSysinfo')) {
      $('btnToolSysinfo').addEventListener('click', () => runSysInfoTo(activeToolTarget, $('toolSheetOutput')));
    }
    if ($('btnRunToolExec')) {
      $('btnRunToolExec').addEventListener('click', () => runExecTo(activeToolTarget, $('toolExecCmd') && $('toolExecCmd').value, $('toolSheetOutput')));
    }
    if ($('toolExecCmd')) {
      $('toolExecCmd').addEventListener('keydown', ev => {
        if (ev.key === 'Enter') runExecTo(activeToolTarget, $('toolExecCmd').value, $('toolSheetOutput'));
      });
    }

    window.addEventListener('resize', () => {
      if (currentTab === 'topology' && topoCtrl) topoCtrl.resize();
      if (currentTab === 'console' && termCtrl) termCtrl.fit();
    });
  }

  function init() {
    ensureDesktop();
    bindEvents();
    applyCapabilities();
    applyLanguage(uiLang, false);
    refreshState();
    setInterval(refreshState, 1800);
    setInterval(() => {
      if (currentTab === 'console' && state.caps.terminal_ws && state.connected && selectedNode) {
        syncAndAutoAttach(selectedNode);
      }
    }, 3000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
