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
      nav_console: '终端',
      nav_desktop: '远程桌面',
      nav_chat: '端到端聊天',
      nav_settings: '账号与设置',
      mob_overview: '总览/VPN',
      mob_topology: '设备与拓扑',
      mob_console: '终端',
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
      act_update: '更新版本',
      act_more: '更多',
      owner_self: '自有设备',
      owner_friend: '好友',
      sec_online_devices: '在线设备',
      btn_replay_fx: '重播动效',
      banner_upgrade_title: '检测到后台特权服务版本落后',
      banner_upgrade_desc: '后台 root 守护进程位于 /Library/Application Support/AetherMesh/aethermesh-daemon，命令行更新前端 .app 不会越权静默覆盖它。点击右侧授权升级一次后，后续仅更新界面将不再提示。',
      btn_upgrade_daemon: '立即升级后台服务',
      btn_dismiss: '暂不提示',
      banner_vision_title: '当前以普通用户权限运行，已自动退回 Real TCP',
      btn_install_daemon: '一次授权后台服务',
      btn_copy_sudo: '复制 sudo 命令',
      kpi_mesh_status: 'Mesh 网络与虚拟网卡',
      kpi_local_agent: '本地智能出口 (SOCKS5 / HTTP)',
      kpi_selected_device: '当前目标设备',
      lbl_address: '监听',
      btn_copy: '复制',
      card_exit_title: '智能出口设备选择',
      card_exit_desc: '访问 *.mesh:<端口> 自动直连对应设备；其余流量经下方选中的出口设备加密转发',
      qa_copy_mesh: '复制域名',
      topo_online: '在线对端',
      topo_direct: '直连链路',
      topo_relay: '多跳链路',
      topo_self_vip: '本机虚拟 IP',
      topo_legend_direct: '直连 P2P',
      topo_legend_relay: '多跳中继',
      topo_mode_split: '并排',
      topo_mode_graph: '拓扑',
      topo_mode_list: '列表',
      topo_reset: '重置布局',
      status_online_tpl: '在线 · {n} 台设备',
      status_offline: '离线',
      tun_running: '运行中',
      tun_off: 'TUN 未开',
      btn_tun_on: '开启网卡',
      btn_tun_off: '关闭网卡',
      agent_off: 'Agent 未开',
      btn_agent_on: '开启 Agent',
      btn_agent_off: '停止 Agent',
      exit_direct_only: '直连 (仅 *.mesh 走 Mesh)',
      lbl_proto: '连接协议：',
      lbl_vip: '虚拟 IP：',
      tag_owned: '自有',
      tag_controlled: '单向受控',
      hop_lan: '局域网直连',
      hop_direct: '直连 1跳',
      hop_relay: '中继 {n}跳',
      hop_wait: '等待打洞',
      btn_connect: '连接',
      btn_disconnect: '断开',
      chat_empty_title: '端到端加密通道已就绪',
      chat_empty_sub: '所有消息均使用 AES-256-GCM 端到端加密传输，发送第一条消息开始对话'
    },
    en: {
      nav_overview: 'Overview & Tunnel',
      nav_topology: 'Devices & Mesh',
      nav_console: 'Terminal',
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
      act_update: 'Update',
      act_more: 'More',
      owner_self: 'My Device',
      owner_friend: 'Contact',
      sec_online_devices: 'Online Devices',
      btn_replay_fx: 'Replay FX',
      banner_upgrade_title: 'Background Privileged Daemon Outdated',
      banner_upgrade_desc: 'The root daemon at /Library/Application Support/AetherMesh/aethermesh-daemon is older than this app. Authorize once on the right to upgrade seamlessly.',
      btn_upgrade_daemon: 'Upgrade Daemon',
      btn_dismiss: 'Dismiss',
      banner_vision_title: 'Running Without Root — Using Real TCP Fallback',
      btn_install_daemon: 'Authorize Service',
      btn_copy_sudo: 'Copy sudo Command',
      kpi_mesh_status: 'Mesh & Virtual NIC',
      kpi_local_agent: 'Local Smart Exit (SOCKS5 / HTTP)',
      kpi_selected_device: 'Selected Target',
      lbl_address: 'Listen',
      btn_copy: 'Copy',
      card_exit_title: 'Smart Exit Device Selection',
      card_exit_desc: '*.mesh:<port> connects directly; other traffic routes via the selected exit below',
      qa_copy_mesh: 'Copy .mesh',
      topo_online: 'Online Peers',
      topo_direct: 'Direct Links',
      topo_relay: 'Multi-Hop',
      topo_self_vip: 'Local Virtual IP',
      topo_legend_direct: 'Direct P2P',
      topo_legend_relay: 'Multi-Hop Relay',
      topo_mode_split: 'Split',
      topo_mode_graph: 'Graph',
      topo_mode_list: 'List',
      topo_reset: 'Reset Layout',
      status_online_tpl: 'Online · {n} Devices',
      status_offline: 'Offline',
      tun_running: 'Active',
      tun_off: 'TUN Off',
      btn_tun_on: 'Enable TUN',
      btn_tun_off: 'Disable TUN',
      agent_off: 'Agent Off',
      btn_agent_on: 'Start Agent',
      btn_agent_off: 'Stop Agent',
      exit_direct_only: 'Direct (*.mesh Only)',
      lbl_proto: 'Transport: ',
      lbl_vip: 'Virtual IP: ',
      tag_owned: 'Mine',
      tag_controlled: 'Controlled',
      hop_lan: 'LAN Direct',
      hop_direct: 'Direct · 1h',
      hop_relay: 'Relay · {n}h',
      hop_wait: 'Punching',
      btn_connect: 'Connect',
      btn_disconnect: 'Disconnect',
      chat_empty_title: 'End-to-End Encrypted Channel Ready',
      chat_empty_sub: 'All messages are protected with AES-256-GCM E2E encryption. Send your first message below.'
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

  function resolveEffectiveTheme(mode) {
    if (mode === 'light' || mode === 'dark') return mode;
    let sysDark = false;
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        sysDark = Boolean(window.matchMedia('(prefers-color-scheme: dark)').matches);
      } catch (_) {}
    }
    return sysDark ? 'dark' : 'light';
  }

  let lastAndroidNativeTheme = '';
  function applyTheme(nextMode, persist) {
    if (nextMode === 'auto' || nextMode === 'light' || nextMode === 'dark') {
      themeMode = nextMode;
      if (persist) safeLocalSet('aether_theme_mode', themeMode);
    }
    const profile = state.profile || 'desktop';
    const effective = resolveEffectiveTheme(themeMode, profile);
    document.documentElement.dataset.theme = effective;
    try {
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.setTheme) {
        window.webkit.messageHandlers.setTheme.postMessage(themeMode === 'auto' ? 'auto' : effective);
      }
    } catch (_) {}
    try {
      if (window.AndroidBridge && typeof window.AndroidBridge.setTheme === 'function' && lastAndroidNativeTheme !== effective) {
        lastAndroidNativeTheme = effective;
        window.AndroidBridge.setTheme(effective);
      }
    } catch (_) {}
    try {
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.aetherBridge) {
        window.webkit.messageHandlers.aetherBridge.postMessage({ action: 'setTheme', theme: effective });
      }
    } catch (_) {}
    try {
      if (typeof window.__aetherSetWinTheme === 'function') {
        window.__aetherSetWinTheme(themeMode === 'auto' ? 'auto' : effective);
      }
    } catch (_) {}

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
    if (termCtrl && typeof termCtrl.setTheme === 'function') {
      termCtrl.setTheme(effective);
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
    if (topoCtrl && typeof topoCtrl.update === 'function') {
      topoCtrl.update(state);
    }
    updateNavIndicators();
    if (persist) {
      lastChatLen = -1;
      refreshState().catch(() => {});
    }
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
    if (p.direct) return p.lan ? tr('hop_lan') : tr('hop_direct');
    if (p.hops > 0) return tr('hop_relay').replace('{n}', String(Number(p.hops)));
    return tr('hop_wait');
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
    if (name !== 'console' && typeof closeTerminalSelectOverlay === 'function') {
      closeTerminalSelectOverlay();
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
    } else if (topoCtrl && typeof topoCtrl.update === 'function') {
      topoCtrl.update(state);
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
      guard_peers: (state.config && Array.isArray(state.config.guard_peers)) ? state.config.guard_peers : undefined,
      bootstrap_addrs: (state.config && Array.isArray(state.config.bootstrap_addrs)) ? state.config.bootstrap_addrs : undefined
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
      badges.appendChild(makePill('pill-green', 'Real TCP · 双栈打洞'));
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
    addPeerKV('路由路径' + (peer.hops > 0 ? ` (${peer.hops} 跳${peer.rtt_ms > 0 ? ' · ' + Math.round(peer.rtt_ms) + ' ms' : ''})` : ''), routeText);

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
    actions.className = 'topo-detail-actions-grid';

    const mkActionBtn = (label, cls, fn) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-sm ' + cls;
      b.textContent = label;
      b.addEventListener('click', fn);
      actions.appendChild(b);
    };

    const isLinuxPeer = String(peer.os || '').toLowerCase().includes('linux');
    if (peer.friend && peer.scope === 'chat') {
      if (state.caps.chat) {
        mkActionBtn('加密聊天', 'btn-primary', () => openChatRoom(peer.node_id, peer.node_id));
      }
      mkActionBtn(tr('act_more') + ' ⋯', 'btn-ghost', () => openDeviceTool(peer));
    } else if (isLinuxPeer) {
      mkActionBtn(tr('act_term'), 'btn-primary', () => openInteractiveTerminal(peer.node_id));
      if (canFileTransfer()) {
        mkActionBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(peer.node_id));
      }
      if (canRemoteDesktop()) {
        mkActionBtn(tr('act_desktop'), 'btn-ghost', () => openRemoteDesktop(peer.node_id, { viewOnly: false }));
      }
      mkActionBtn(tr('act_more') + ' ⋯', 'btn-ghost', () => openDeviceTool(peer));
    } else {
      if (canRemoteDesktop()) {
        mkActionBtn(tr('act_desktop'), 'btn-primary', () => openRemoteDesktop(peer.node_id, { viewOnly: false }));
      }
      mkActionBtn(tr('act_term'), canRemoteDesktop() ? 'btn-ghost' : 'btn-primary', () => openInteractiveTerminal(peer.node_id));
      if (canFileTransfer()) {
        mkActionBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(peer.node_id));
      }
      mkActionBtn(tr('act_more') + ' ⋯', 'btn-ghost', () => openDeviceTool(peer));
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
    } else if (raw.indexOf('darwin') >= 0 || raw.indexOf('mac') >= 0) {
      const scr = document.createElementNS(ns, 'rect');
      scr.setAttribute('x', '4'); scr.setAttribute('y', '4'); scr.setAttribute('width', '16'); scr.setAttribute('height', '11'); scr.setAttribute('rx', '2');
      const base = document.createElementNS(ns, 'path');
      base.setAttribute('d', 'M2 19h20');
      svg.appendChild(scr); svg.appendChild(base);
    } else if (raw.indexOf('win') >= 0) {
      [[3, 3, 8, 8], [13, 3, 8, 8], [3, 13, 8, 8], [13, 13, 8, 8]].forEach(b => {
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', String(b[0])); rect.setAttribute('y', String(b[1]));
        rect.setAttribute('width', String(b[2])); rect.setAttribute('height', String(b[3])); rect.setAttribute('rx', '1.5');
        svg.appendChild(rect);
      });
    } else {
      const r1 = document.createElementNS(ns, 'rect');
      r1.setAttribute('x', '3'); r1.setAttribute('y', '4'); r1.setAttribute('width', '18'); r1.setAttribute('height', '6.5'); r1.setAttribute('rx', '1.8');
      const r2 = document.createElementNS(ns, 'rect');
      r2.setAttribute('x', '3'); r2.setAttribute('y', '13.5'); r2.setAttribute('width', '18'); r2.setAttribute('height', '6.5'); r2.setAttribute('rx', '1.8');
      const d1 = document.createElementNS(ns, 'circle');
      d1.setAttribute('cx', '7'); d1.setAttribute('cy', '7.25'); d1.setAttribute('r', '0.9'); d1.setAttribute('fill', 'currentColor');
      const d2 = document.createElementNS(ns, 'circle');
      d2.setAttribute('cx', '7'); d2.setAttribute('cy', '16.75'); d2.setAttribute('r', '0.9'); d2.setAttribute('fill', 'currentColor');
      svg.appendChild(r1); svg.appendChild(r2); svg.appendChild(d1); svg.appendChild(d2);
    }
    wrap.appendChild(svg);
    return wrap;
  }

  function formatLatencyBadge(p) {
    if (p && p.rtt_ms > 0) {
      const ms = Math.round(p.rtt_ms);
      return { cls: ms < 80 ? 'pill-green' : 'pill-amber', text: ms + ' ms' };
    }
    if (p && p.lan) return { cls: 'pill-green', text: uiLang === 'en' ? 'LAN · <2ms' : '局域网 · <2ms' };
    if (p && p.direct) return { cls: 'pill-green', text: uiLang === 'en' ? 'P2P · 1 hop' : '直连 · 1跳' };
    if (p && p.hops > 0) return { cls: 'pill-amber', text: (uiLang === 'en' ? 'Relay · ' : '中继 · ') + p.hops + (uiLang === 'en' ? 'h' : '跳') };
    return { cls: 'pill-muted', text: formatHopText(p) };
  }

  function createUUDeviceCard(p, cardContext) {
    const card = document.createElement('div');
    card.className = 'device-card-item uu-device-card' + (p.node_id === selectedNode ? ' selected' : '');
    card.addEventListener('click', () => selectPeer(p.node_id));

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
      b.addEventListener('click', ev => {
        ev.stopPropagation();
        handler(ev);
      });
      actRow.appendChild(b);
    };
    const isDesktopHub = cardContext === 'desktop';
    const isLinuxPeer = String(p.os || '').toLowerCase().includes('linux');
    if (isDesktopHub) {
      if (canRemoteDesktop()) {
        mkBtn(tr('btn_start_control'), 'btn-primary', () => openRemoteDesktop(p.node_id, { viewOnly: false }));
        mkBtn(tr('act_view_only'), 'btn-ghost', () => openRemoteDesktop(p.node_id, { viewOnly: true }));
      }
      if (canFileTransfer()) {
        mkBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(p.node_id));
      }
    } else if (p.friend && p.scope === 'chat') {
      if (state.caps.chat) {
        mkBtn(uiLang === 'en' ? 'Chat' : '聊天', 'btn-primary', () => openChatRoom(p.node_id, p.node_id));
      }
      mkBtn('⋯', 'btn-ghost', () => openDeviceTool(p));
    } else if (isLinuxPeer) {
      mkBtn(tr('act_term'), 'btn-primary', () => openInteractiveTerminal(p.node_id));
      if (canFileTransfer()) {
        mkBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(p.node_id));
      }
      mkBtn(tr('act_more') + ' ⋯', 'btn-ghost', () => openDeviceTool(p));
    } else {
      if (canRemoteDesktop()) {
        mkBtn(tr('act_desktop'), 'btn-primary', () => openRemoteDesktop(p.node_id, { viewOnly: false }));
      }
      mkBtn(tr('act_term'), canRemoteDesktop() ? 'btn-ghost' : 'btn-primary', () => openInteractiveTerminal(p.node_id));
      if (canFileTransfer()) {
        mkBtn(tr('act_files'), 'btn-ghost', () => openFileTransfer(p.node_id));
      }
      mkBtn(tr('act_more') + ' ⋯', 'btn-ghost', () => openDeviceTool(p));
    }
    card.appendChild(actRow);
    return card;
  }

  function renderDeviceCards(peers) {
    const listEl = $('deviceCardsList');
    const countBadge = $('deviceListCountBadge');
    if (countBadge) countBadge.textContent = peers.length + (uiLang === 'en' ? '' : ' 台');
    if (!listEl) return;

    const scrollBox = listEl.closest('.content');
    const prevScroll = scrollBox ? scrollBox.scrollTop : 0;

    const frag = document.createDocumentFragment();
    if (peers.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = state.connected
        ? '正在通过去中心化引导与局域网发现同账号设备...'
        : '尚未连接 Mesh 网络，请先登录或点击连接';
      frag.appendChild(empty);
    } else {
      peers.forEach(p => {
        frag.appendChild(createUUDeviceCard(p));
      });
    }
    listEl.replaceChildren(frag);
    if (scrollBox && scrollBox.scrollTop !== prevScroll) {
      scrollBox.scrollTop = prevScroll;
    }
  }

  /* ==================== Device Quick Tool Sheet & Commands ==================== */
  function openDeviceTool(peer) {
    if (!peer) return;
    activeToolTarget = peer.node_id;
    selectedNode = peer.node_id;
    topoSelectedId = peer.node_id;
    if (topoCtrl) {
      topoCtrl.selectNode(topoSelectedId);
    }
    // Update selected highlight in-place without tearing down the background list or resetting scroll.
    const listEl = $('deviceCardsList');
    if (listEl) {
      listEl.querySelectorAll('.uu-device-card').forEach(card => {
        const nameEl = card.querySelector('.device-card-title');
        card.classList.toggle('selected', Boolean(nameEl && nameEl.textContent === peer.node_id));
      });
    }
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

  /* ==================== Remote Peer Latest APK Push & Update ==================== */
  let peerUpdTargetPeer = null;
  let peerUpdLocalPkg = null;
  let peerUpdCustomFile = null;
  let peerUpdPollTimer = null;
  let peerUpdRunning = false;

  function stopPeerUpdatePolling() {
    if (peerUpdPollTimer) {
      clearInterval(peerUpdPollTimer);
      peerUpdPollTimer = null;
    }
  }

  function formatSizeMB(bytes) {
    const n = Number(bytes || 0);
    if (n <= 0) return '0 B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function peerUpdateProfile(peer) {
    const osRaw = String((peer && peer.os) || '').toLowerCase();
    const archRaw = String((peer && peer.arch) || '').toLowerCase();
    if (osRaw.includes('win')) {
      return {
        os: 'windows',
        arch: archRaw || 'amd64',
        pkgLabel: 'EXE 安装包',
        defaultName: 'AetherMesh-Setup.exe',
        pickBtn: '选择本地 EXE',
        accept: '.exe',
        doneToast: 'Windows 设备已完成更新并重新上线！',
        note: '通过现有端到端加密 Mesh 隧道直接传输并校验 SHA-256；传输过程自动使用 .bin 暂存避免 Defender 拦截。若目标设备已具备管理员权限将静默覆盖安装并自动重启，否则将保存安装包到桌面并拉起 UAC 安装确认。'
      };
    }
    if (osRaw.includes('linux')) {
      return {
        os: 'linux',
        arch: archRaw || 'amd64',
        pkgLabel: 'Linux 二进制',
        defaultName: 'aethermesh',
        pickBtn: '选择本地二进制',
        accept: '*',
        doneToast: 'Linux 设备已完成更新并重新上线！',
        note: '通过现有端到端加密 Mesh 隧道直接传输对应架构的 Linux ELF 二进制并校验 SHA-256，校验及烟测通过后原子替换并平滑重启服务。'
      };
    }
    if (osRaw.includes('darwin') || osRaw.includes('mac')) {
      return {
        os: 'darwin',
        arch: archRaw || 'arm64',
        pkgLabel: 'macOS 安装包',
        defaultName: 'AetherMesh.app',
        pickBtn: '仅支持本机更新',
        accept: '.pkg,.dmg',
        doneToast: '设备已完成更新并重新上线！',
        note: 'macOS 应用包请在本机直接更新，暂不支持远程覆盖替换 .app。'
      };
    }
    return {
      os: 'android',
      arch: archRaw || 'arm64',
      pkgLabel: 'APK',
      defaultName: 'AetherMesh-arm64.apk',
      pickBtn: '选择本地 APK',
      accept: '.apk,application/vnd.android.package-archive',
      doneToast: '手机端已完成更新并重新上线！',
      note: '通过现有端到端加密 Mesh 隧道直接传输并校验 SHA-256；已 Root 的 Android 手机将自动静默覆盖安装并拉起新版 App，未 Root 设备将自动把安装包保存到手机目录。'
    };
  }

  function renderPeerUpdatePkgUI() {
    const prof = peerUpdateProfile(peerUpdTargetPeer);
    const nameEl = $('peerUpdPkgName');
    const metaEl = $('peerUpdPkgMeta');
    const pathEl = $('peerUpdPkgPath');
    const startBtn = $('btnPeerUpdStart');
    if (peerUpdCustomFile) {
      if (nameEl) nameEl.textContent = peerUpdCustomFile.name + '（已手动选择）';
      if (metaEl) metaEl.textContent = formatSizeMB(peerUpdCustomFile.size) + ' · 本地文件直传';
      if (pathEl) {
        pathEl.textContent = '将直接上传此 ' + prof.pkgLabel + ' 并自动校验 SHA-256';
        pathEl.classList.remove('is-hidden');
      }
      if (startBtn && !peerUpdRunning) startBtn.disabled = prof.os === 'darwin';
      return;
    }
    if (peerUpdLocalPkg && peerUpdLocalPkg.found) {
      if (nameEl) nameEl.textContent = peerUpdLocalPkg.filename || prof.defaultName;
      const shortHash = peerUpdLocalPkg.sha256 ? peerUpdLocalPkg.sha256.slice(0, 12) : '';
      if (metaEl) {
        metaEl.textContent = [
          formatSizeMB(peerUpdLocalPkg.size),
          peerUpdLocalPkg.mod_time || '',
          shortHash ? ('SHA256 ' + shortHash) : ''
        ].filter(Boolean).join(' · ');
      }
      if (pathEl) {
        pathEl.textContent = (peerUpdLocalPkg.source ? '[' + peerUpdLocalPkg.source + '] ' : '') + (peerUpdLocalPkg.path || '');
        pathEl.classList.remove('is-hidden');
      }
      if (startBtn && !peerUpdRunning) startBtn.disabled = prof.os === 'darwin';
    } else {
      if (nameEl) nameEl.textContent = prof.os === 'darwin' ? 'macOS 暂不支持远程推送覆盖' : ('未自动检测到本地 ' + prof.pkgLabel);
      if (metaEl) metaEl.textContent = (peerUpdLocalPkg && peerUpdLocalPkg.error) || ('请点击右侧「' + prof.pickBtn + '」指定 ' + prof.defaultName);
      if (pathEl) pathEl.classList.add('is-hidden');
      if (startBtn && !peerUpdRunning) startBtn.disabled = true;
    }
  }

  async function refreshLocalUpdatePackage() {
    const prof = peerUpdateProfile(peerUpdTargetPeer);
    peerUpdCustomFile = null;
    if ($('peerUpdFileInput')) {
      $('peerUpdFileInput').value = '';
      $('peerUpdFileInput').setAttribute('accept', prof.accept);
    }
    if ($('btnPeerUpdPickFile')) {
      $('btnPeerUpdPickFile').textContent = prof.pickBtn;
      $('btnPeerUpdPickFile').disabled = prof.os === 'darwin';
    }
    if ($('peerUpdNote')) $('peerUpdNote').textContent = prof.note;
    if ($('peerUpdPkgName')) $('peerUpdPkgName').textContent = '正在检测本机最新 ' + prof.pkgLabel + '...';
    if ($('peerUpdPkgMeta')) $('peerUpdPkgMeta').textContent = '自动搜索 ' + prof.os + '/' + prof.arch + ' 构建产物与桌面目录...';
    try {
      peerUpdLocalPkg = await API.fetchLocalUpdatePackage(prof.os, prof.arch);
    } catch (err) {
      peerUpdLocalPkg = { found: false, error: errMsg(err) };
    }
    renderPeerUpdatePkgUI();
  }

  function renderPeerUpdateJobProgress(job) {
    const wrap = $('peerUpdProgressWrap');
    const bar = $('peerUpdBarFill');
    const msg = $('peerUpdMsg');
    const metrics = $('peerUpdMetrics');
    const detail = $('peerUpdDetail');
    const startBtn = $('btnPeerUpdStart');
    if (wrap) wrap.classList.remove('is-hidden');

    const step = Number((job && job.step) || 1);
    const st = (job && job.state) || 'probing';
    for (let i = 1; i <= 4; i++) {
      const el = $('peerUpdStep' + i);
      if (!el) continue;
      el.classList.toggle('done', st === 'done' || i < step);
      el.classList.toggle('active', st !== 'done' && st !== 'error' && i === step);
      el.classList.toggle('err', st === 'error' && i === step);
    }

    const pct = st === 'done' ? 100 : Math.max(0, Math.min(100, Number((job && job.percent) || 0)));
    if (bar) {
      bar.style.width = (st === 'probing' ? 8 : Math.max(pct, st === 'uploading' ? 10 : pct)) + '%';
      bar.classList.toggle('is-done', st === 'done');
      bar.classList.toggle('is-err', st === 'error');
    }
    if (msg) {
      msg.textContent = (job && (job.message || job.error)) || '处理中...';
      msg.classList.toggle('is-done', st === 'done');
      msg.classList.toggle('is-err', st === 'error');
    }
    if (metrics) {
      const parts = [pct + '%'];
      if (job && job.speed_kbps > 0 && st === 'uploading') {
        parts.push(job.speed_kbps >= 1024 ? ((job.speed_kbps / 1024).toFixed(1) + ' MB/s') : (job.speed_kbps + ' KB/s'));
      }
      if (job && job.via) parts.push(job.via);
      if (job && job.duration_ms > 0 && (st === 'done' || st === 'error')) {
        parts.push((job.duration_ms / 1000).toFixed(1) + 's');
      }
      metrics.textContent = parts.join(' · ');
    }
    if (detail) {
      const d = (job && (job.detail || job.error)) || '';
      if (d) {
        detail.textContent = d;
        detail.classList.remove('is-hidden');
      } else {
        detail.classList.add('is-hidden');
      }
    }

    if (st === 'done' || st === 'error') {
      peerUpdRunning = false;
      stopPeerUpdatePolling();
      if (startBtn) {
        startBtn.disabled = false;
        startBtn.textContent = st === 'done' ? '再次推送更新' : '重试推送更新';
      }
      if (st === 'done') {
        refreshState().catch(() => {});
      }
      const prof = peerUpdateProfile(peerUpdTargetPeer);
      toast(st === 'done' ? (job && job.install_mode === 'win_setup_uac' ? '已推送至 Windows 桌面，请点一下 UAC 确认' : prof.doneToast) : ('更新失败：' + ((job && job.error) || '未知错误')));
    }
  }

  /* ==================== Node-to-Node Zero-Disk Speedtest ==================== */
  let peerSpdTargetPeer = null;
  let peerSpdPollTimer = null;
  let peerSpdRunning = false;
  let peerSpdJobId = '';
  let peerSpdDurationSec = 5;
  let peerSpdStreams = 4;

  function stopPeerSpeedtestPolling() {
    if (peerSpdPollTimer) {
      clearInterval(peerSpdPollTimer);
      peerSpdPollTimer = null;
    }
  }

  function formatSpdRate(mbps) {
    const v = Number(mbps || 0);
    if (!Number.isFinite(v) || v <= 0) return '-- Mbps';
    if (v >= 1000) return (v / 1000).toFixed(2) + ' Gbps';
    return v.toFixed(v >= 100 ? 1 : 2) + ' Mbps';
  }

  function updatePeerSpeedtestControlButtons() {
    document.querySelectorAll('#peerSpdDurationGroup [data-spd-dur]').forEach(btn => {
      const active = Number(btn.getAttribute('data-spd-dur')) === peerSpdDurationSec;
      btn.classList.toggle('btn-primary', active);
      btn.classList.toggle('btn-ghost', !active);
    });
    document.querySelectorAll('#peerSpdStreamsGroup [data-spd-streams]').forEach(btn => {
      const active = Number(btn.getAttribute('data-spd-streams')) === peerSpdStreams;
      btn.classList.toggle('btn-primary', active);
      btn.classList.toggle('btn-ghost', !active);
    });
  }

  function resetPeerSpeedtestCards() {
    if ($('spdValPing')) $('spdValPing').textContent = '-- ms';
    if ($('spdSubPing')) $('spdSubPing').textContent = '最小 -- / 最大 --';
    if ($('spdValSingleDL')) $('spdValSingleDL').textContent = '-- Mbps';
    if ($('spdSubSingleDL')) $('spdSubSingleDL').textContent = '-- MB/s · 0 MB';
    if ($('spdValMultiDL')) $('spdValMultiDL').textContent = '-- Mbps';
    if ($('spdSubMultiDL')) $('spdSubMultiDL').textContent = '-- MB/s · 0 MB';
    if ($('spdValMultiUL')) $('spdValMultiUL').textContent = '-- Mbps';
    if ($('spdSubMultiUL')) $('spdSubMultiUL').textContent = '-- MB/s · 0 MB';
    ['spdCardPing', 'spdCardSingleDL', 'spdCardMultiDL', 'spdCardMultiUL'].forEach(id => {
      if ($(id)) $(id).classList.remove('is-active');
    });
    for (let i = 1; i <= 4; i++) {
      const el = $('peerSpdStep' + i);
      if (el) el.classList.remove('done', 'active', 'err');
    }
    if ($('peerSpdBarFill')) {
      $('peerSpdBarFill').style.width = '0%';
      $('peerSpdBarFill').classList.remove('is-done', 'is-err');
    }
    if ($('peerSpdMsg')) {
      $('peerSpdMsg').textContent = '点击下方开始测速（零磁盘读写、不额外开端口）';
      $('peerSpdMsg').classList.remove('is-done', 'is-err');
    }
    if ($('peerSpdMetrics')) $('peerSpdMetrics').textContent = '0%';
    if ($('peerSpdMetaLine')) $('peerSpdMetaLine').classList.add('is-hidden');
  }

  function renderPeerSpeedtestJob(job) {
    if (!job) return;
    const st = job.state || 'running';
    const phase = job.phase || 'ping';
    const step = Number(job.step || 1);
    const pct = st === 'done' ? 100 : Math.max(0, Math.min(100, Number(job.percent || 0)));

    for (let i = 1; i <= 4; i++) {
      const el = $('peerSpdStep' + i);
      if (!el) continue;
      el.classList.toggle('done', st === 'done' || i < step);
      el.classList.toggle('active', st === 'running' && i === step);
      el.classList.toggle('err', st === 'error' && i === step);
    }
    const cardMap = { ping: 'spdCardPing', dl_single: 'spdCardSingleDL', dl_multi: 'spdCardMultiDL', ul_multi: 'spdCardMultiUL' };
    Object.keys(cardMap).forEach(k => {
      const el = $(cardMap[k]);
      if (el) el.classList.toggle('is-active', st === 'running' && phase === k);
    });

    if ($('peerSpdBarFill')) {
      $('peerSpdBarFill').style.width = pct + '%';
      $('peerSpdBarFill').classList.toggle('is-done', st === 'done');
      $('peerSpdBarFill').classList.toggle('is-err', st === 'error');
    }
    if ($('peerSpdMsg')) {
      $('peerSpdMsg').textContent = job.message || job.error || '测速中...';
      $('peerSpdMsg').classList.toggle('is-done', st === 'done');
      $('peerSpdMsg').classList.toggle('is-err', st === 'error');
    }
    if ($('peerSpdMetrics')) {
      const parts = [pct + '%'];
      if (st === 'running' && job.live_mbps > 0) parts.push(formatSpdRate(job.live_mbps));
      if ((st === 'done' || st === 'error') && job.duration_ms > 0) parts.push((job.duration_ms / 1000).toFixed(1) + 's');
      $('peerSpdMetrics').textContent = parts.join(' · ');
    }

    const r = job.result;
    if (r) {
      if (r.ping_avg_ms > 0) {
        if ($('spdValPing')) $('spdValPing').textContent = r.ping_avg_ms.toFixed(1) + ' ms';
        if ($('spdSubPing')) $('spdSubPing').textContent = '最小 ' + r.ping_min_ms.toFixed(1) + ' / 最大 ' + r.ping_max_ms.toFixed(1) + ' · 抖动 ' + r.jitter_ms.toFixed(1) + ' ms';
      }
      if (r.single_dl && (r.single_dl.bytes > 0 || r.single_dl.mbps > 0)) {
        if ($('spdValSingleDL')) $('spdValSingleDL').textContent = formatSpdRate(r.single_dl.mbps);
        if ($('spdSubSingleDL')) $('spdSubSingleDL').textContent = r.single_dl.mb_per_sec.toFixed(2) + ' MB/s · ' + formatSizeMB(r.single_dl.bytes);
      } else if (st === 'running' && phase === 'dl_single' && job.live_mbps > 0) {
        if ($('spdValSingleDL')) $('spdValSingleDL').textContent = formatSpdRate(job.live_mbps);
        if ($('spdSubSingleDL')) $('spdSubSingleDL').textContent = Number(job.live_mb_per_sec || 0).toFixed(2) + ' MB/s · ' + formatSizeMB(job.bytes_so_far);
      }
      if (r.multi_dl && (r.multi_dl.bytes > 0 || r.multi_dl.mbps > 0)) {
        if ($('spdValMultiDL')) $('spdValMultiDL').textContent = formatSpdRate(r.multi_dl.mbps);
        if ($('spdSubMultiDL')) $('spdSubMultiDL').textContent = r.multi_dl.mb_per_sec.toFixed(2) + ' MB/s · ' + formatSizeMB(r.multi_dl.bytes) + ' (' + r.multi_dl.streams + '流)';
      } else if (st === 'running' && phase === 'dl_multi' && job.live_mbps > 0) {
        if ($('spdValMultiDL')) $('spdValMultiDL').textContent = formatSpdRate(job.live_mbps);
        if ($('spdSubMultiDL')) $('spdSubMultiDL').textContent = Number(job.live_mb_per_sec || 0).toFixed(2) + ' MB/s · ' + formatSizeMB(job.bytes_so_far);
      }
      if (r.multi_ul && (r.multi_ul.bytes > 0 || r.multi_ul.mbps > 0)) {
        if ($('spdValMultiUL')) $('spdValMultiUL').textContent = formatSpdRate(r.multi_ul.mbps);
        if ($('spdSubMultiUL')) $('spdSubMultiUL').textContent = r.multi_ul.mb_per_sec.toFixed(2) + ' MB/s · ' + formatSizeMB(r.multi_ul.bytes) + ' (' + r.multi_ul.streams + '流)';
      } else if (st === 'running' && phase === 'ul_multi' && job.live_mbps > 0) {
        if ($('spdValMultiUL')) $('spdValMultiUL').textContent = formatSpdRate(job.live_mbps);
        if ($('spdSubMultiUL')) $('spdSubMultiUL').textContent = Number(job.live_mb_per_sec || 0).toFixed(2) + ' MB/s · ' + formatSizeMB(job.bytes_so_far);
      }

      const linkPill = $('peerSpdLinkPill');
      if (linkPill) {
        const modeTxt = (r.direct ? '直连 ' : '中继 ') + (r.transport || 'mesh') + (r.pool_size > 1 ? (' ×' + r.pool_size) : '');
        linkPill.textContent = modeTxt;
        linkPill.className = 'pill ' + (r.direct ? 'pill-green' : 'pill-amber');
      }
      const metaEl = $('peerSpdMetaLine');
      if (metaEl) {
        const viaTxt = (r.via && r.via.length) ? ('路由: ' + r.via.join(' → ')) : '';
        const osTxt = [r.remote_os, r.remote_arch].filter(Boolean).join('/');
        metaEl.textContent = [
          osTxt ? ('对端: ' + osTxt) : '',
          r.pool_size > 0 ? ('底层连接池: ' + r.pool_size + ' 条') : '',
          viaTxt
        ].filter(Boolean).join(' · ');
        if (metaEl.textContent) metaEl.classList.remove('is-hidden');
      }
    }

    if (st === 'done' || st === 'error' || st === 'canceled') {
      peerSpdRunning = false;
      peerSpdJobId = '';
      stopPeerSpeedtestPolling();
      const startBtn = $('btnPeerSpdStart');
      if (startBtn) {
        startBtn.disabled = false;
        startBtn.textContent = st === 'done' ? '重新测速' : '再次测速';
      }
      if (st === 'done' && r) {
        toast('测速完成：并发下载 ' + formatSpdRate(r.multi_dl && r.multi_dl.mbps) + ' · 上传 ' + formatSpdRate(r.multi_ul && r.multi_ul.mbps));
      } else if (st === 'error') {
        toast('测速失败：' + (job.error || '未知错误'));
      }
    }
  }

  function openPeerSpeedtestSheet(peer) {
    if (!peer || !peer.node_id) return toast('请先选择目标设备');
    closeModal('deviceToolSheet');
    stopPeerSpeedtestPolling();
    if (peerSpdRunning && peerSpdJobId) {
      API.cancelPeerSpeedtest(peerSpdJobId).catch(() => {});
    }
    peerSpdRunning = false;
    peerSpdJobId = '';
    peerSpdTargetPeer = peer;

    if ($('peerSpdTargetLine')) {
      $('peerSpdTargetLine').textContent = '目标设备：' + peer.node_id + (peer.virtual_ip ? (' (' + peer.virtual_ip + ')') : '');
    }
    const pill = $('peerSpdLinkPill');
    if (pill) {
      pill.textContent = (peer.direct ? '直连 ' : '中继 ') + (peer.transport || 'mesh');
      pill.className = 'pill ' + (peer.direct ? 'pill-green' : 'pill-blue');
    }
    if ($('btnPeerSpdStart')) {
      $('btnPeerSpdStart').textContent = '开始测速';
      $('btnPeerSpdStart').disabled = false;
    }
    updatePeerSpeedtestControlButtons();
    resetPeerSpeedtestCards();
    openModal('peerSpeedtestSheet');
  }

  async function startPeerSpeedtestRun() {
    if (peerSpdRunning) {
      if (peerSpdJobId) {
        await API.cancelPeerSpeedtest(peerSpdJobId).catch(() => {});
      }
      return;
    }
    if (!peerSpdTargetPeer || !peerSpdTargetPeer.node_id) return toast('未选择目标设备');
    if (!state.connected) return toast('请先连接 Mesh 网络');

    peerSpdRunning = true;
    resetPeerSpeedtestCards();
    const startBtn = $('btnPeerSpdStart');
    if (startBtn) startBtn.textContent = '停止测速';

    try {
      const resp = await API.startPeerSpeedtest(peerSpdTargetPeer.node_id, {
        streams: peerSpdStreams,
        duration_sec: peerSpdDurationSec,
        max_mb_per_stream: peerSpdDurationSec >= 10 ? 128 : 64
      });
      const job = resp && resp.job;
      if (!job || !job.job_id) throw new Error('未能创建测速任务');
      peerSpdJobId = job.job_id;
      renderPeerSpeedtestJob(job);

      stopPeerSpeedtestPolling();
      let pollBusy = false;
      peerSpdPollTimer = setInterval(async () => {
        if (pollBusy || !peerSpdJobId) return;
        pollBusy = true;
        try {
          const cur = await API.fetchPeerSpeedtestStatus(peerSpdJobId);
          renderPeerSpeedtestJob(cur);
        } catch (err) {
          peerSpdRunning = false;
          peerSpdJobId = '';
          stopPeerSpeedtestPolling();
          renderPeerSpeedtestJob({ state: 'error', step: 1, message: '查询测速状态失败', error: errMsg(err) });
        } finally {
          pollBusy = false;
        }
      }, 300);
    } catch (err) {
      peerSpdRunning = false;
      peerSpdJobId = '';
      if (startBtn) startBtn.textContent = '重新测速';
      renderPeerSpeedtestJob({ state: 'error', step: 1, message: errMsg(err), error: errMsg(err) });
    }
  }

  function openPeerUpdateSheet(peer) {
    if (!peer || !peer.node_id) return toast('请先选择目标设备');
    closeModal('deviceToolSheet');
    stopPeerUpdatePolling();
    peerUpdRunning = false;
    peerUpdTargetPeer = peer;

    if ($('peerUpdTargetLine')) {
      $('peerUpdTargetLine').textContent = '目标设备：' + peer.node_id + (peer.virtual_ip ? (' (' + peer.virtual_ip + ')') : '');
    }
    const osPill = $('peerUpdTargetOsPill');
    if (osPill) {
      const osTxt = [peer.os || 'device', peer.arch || ''].filter(Boolean).join('/');
      osPill.textContent = osTxt;
      osPill.className = 'pill ' + (String(peer.os || '').toLowerCase().includes('android') ? 'pill-green' : 'pill-blue');
    }
    if ($('peerUpdProgressWrap')) $('peerUpdProgressWrap').classList.add('is-hidden');
    if ($('peerUpdDetail')) $('peerUpdDetail').classList.add('is-hidden');
    if ($('btnPeerUpdStart')) {
      $('btnPeerUpdStart').textContent = '一键推送并更新';
      $('btnPeerUpdStart').disabled = true;
    }

    openModal('peerUpdateSheet');
    refreshLocalUpdatePackage();
  }

  async function startPeerUpdatePush() {
    if (peerUpdRunning) return;
    if (!peerUpdTargetPeer || !peerUpdTargetPeer.node_id) return toast('未选择目标设备');
    if (!state.connected) return toast('请先连接 Mesh 网络');
    const prof = peerUpdateProfile(peerUpdTargetPeer);
    if (prof.os === 'darwin') return toast('macOS 设备请直接在本地更新');
    if (!peerUpdCustomFile && !(peerUpdLocalPkg && peerUpdLocalPkg.found)) {
      return toast('请先选择本地 ' + prof.pkgLabel);
    }

    peerUpdRunning = true;
    const startBtn = $('btnPeerUpdStart');
    if (startBtn) {
      startBtn.disabled = true;
      startBtn.textContent = '正在推送更新...';
    }

    try {
      const opts = peerUpdCustomFile
        ? { file: peerUpdCustomFile, target_os: prof.os, target_arch: prof.arch }
        : { package_path: peerUpdLocalPkg.path, target_os: prof.os, target_arch: prof.arch };
      const resp = await API.startPeerUpdate(peerUpdTargetPeer.node_id, opts);
      const job = resp && resp.job;
      if (!job || !job.job_id) throw new Error('未能创建更新任务');
      renderPeerUpdateJobProgress(job);

      stopPeerUpdatePolling();
      let pollBusy = false;
      let pollFailures = 0;
      peerUpdPollTimer = setInterval(async () => {
        if (pollBusy) return;
        pollBusy = true;
        try {
          const cur = await API.fetchPeerUpdateStatus(job.job_id);
          pollFailures = 0;
          renderPeerUpdateJobProgress(cur);
        } catch (pollErr) {
          pollFailures++;
          if (pollFailures >= 6) {
            peerUpdRunning = false;
            stopPeerUpdatePolling();
            renderPeerUpdateJobProgress({
              state: 'error',
              step: 2,
              message: '查询更新进度失败',
              error: errMsg(pollErr)
            });
          }
        } finally {
          pollBusy = false;
        }
      }, 350);
    } catch (err) {
      peerUpdRunning = false;
      renderPeerUpdateJobProgress({
        state: 'error',
        step: 1,
        message: '启动更新失败',
        error: errMsg(err)
      });
    }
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

  function updateTerminalEmptyState() {
    const ov = $('termEmptyOverlay');
    if (!ov) return;
    const hasSession = Boolean((termSessions && termSessions.length > 0) || (termCtrl && typeof termCtrl.isOpen === 'function' && termCtrl.isOpen()));
    ov.classList.toggle('is-hidden', hasSession);
    const sub = $('termEmptySub');
    if (sub && !hasSession) {
      const target = ($('ptyTargetSelect') && $('ptyTargetSelect').value) || selectedNode || '';
      sub.textContent = target
        ? `当前目标：${target === 'local' ? '本机 Termux' : target} · 直连原生 PTY / ConPTY，支持 vim、htop、tmux 与全键盘交互`
        : '直连目标设备的 PTY / ConPTY 会话，支持 vim、htop、tmux 与全键盘交互';
    }
  }

  let termSelectOpen = false;
  let termSelectLastSnap = null;

  function isTermSelectOpen() {
    const ov = $('termSelectOverlay');
    return Boolean(termSelectOpen && ov && !ov.classList.contains('is-hidden'));
  }

  function getTermSelectOverlayText() {
    const pre = $('termSelectPre');
    if (!pre || typeof window.getSelection !== 'function') return '';
    const sel = window.getSelection();
    if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return '';
    const anchor = sel.anchorNode;
    const focus = sel.focusNode;
    if ((anchor && pre.contains(anchor)) || (focus && pre.contains(focus))) {
      return sel.toString() || '';
    }
    return '';
  }

  function updateTerminalSelectToolbar() {
    const btn = $('btnTermCopySel');
    const hint = $('termSelectHint');
    if (!btn) return;
    const sel = getTermSelectOverlayText();
    if (sel) {
      const n = sel.length;
      btn.textContent = `复制选中 (${n}字)`;
      if (hint) hint.textContent = `已选中 ${n} 个字符 · 可继续拖动水滴微调`;
    } else {
      btn.textContent = '复制选中';
      if (hint) hint.textContent = '长按或拖动文字自由选区';
    }
  }

  function selectWordAtPointInPre(preEl, clientX, clientY) {
    if (!preEl || typeof window.getSelection !== 'function') return false;
    try {
      let node = null;
      let offset = 0;
      if (typeof document.caretPositionFromPoint === 'function') {
        const pos = document.caretPositionFromPoint(clientX, clientY);
        if (pos && pos.offsetNode) {
          node = pos.offsetNode;
          offset = pos.offset || 0;
        }
      } else if (typeof document.caretRangeFromPoint === 'function') {
        const r = document.caretRangeFromPoint(clientX, clientY);
        if (r && r.startContainer) {
          node = r.startContainer;
          offset = r.startOffset || 0;
        }
      }
      if (!node || !preEl.contains(node) || node.nodeType !== 3) return false;
      const text = node.textContent || '';
      if (!text) return false;
      const len = text.length;
      let idx = Math.max(0, Math.min(offset, len - 1));
      const isSpace = ch => /\s/.test(ch);
      if (isSpace(text[idx]) && idx > 0 && !isSpace(text[idx - 1])) idx--;
      if (isSpace(text[idx])) return false;

      let start = idx;
      let end = idx + 1;
      const maxSpan = 160;
      while (start > 0 && !isSpace(text[start - 1]) && (end - start) < maxSpan) start--;
      while (end < len && !isSpace(text[end]) && (end - start) < maxSpan) end++;

      const range = document.createRange();
      range.setStart(node, start);
      range.setEnd(node, end);
      const sel = window.getSelection();
      if (sel) {
        sel.removeAllRanges();
        sel.addRange(range);
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  function openTerminalSelectOverlay(longPressPos) {
    const ov = $('termSelectOverlay');
    const pre = $('termSelectPre');
    const scroll = $('termSelectScroll');
    if (!ov || !pre || !termCtrl || typeof termCtrl.getBufferSnapshot !== 'function') return false;
    const snap = termCtrl.getBufferSnapshot();
    if (!snap || !snap.fullText) {
      toast('当前终端暂无可复制文字');
      return false;
    }
    termSelectLastSnap = snap;
    termSelectOpen = true;
    if (typeof termCtrl.blur === 'function') termCtrl.blur();
    pre.textContent = snap.fullText;
    ov.classList.remove('is-hidden');
    ov.setAttribute('aria-hidden', 'false');
    if ($('btnSelectPTY')) $('btnSelectPTY').classList.add('is-active');
    if ($('btnTouchSelectPTY')) $('btnTouchSelectPTY').classList.add('is-active');
    updateTerminalSelectToolbar();

    requestAnimationFrame(() => {
      if (!isTermSelectOpen()) return;
      if (scroll) {
        if (snap.atBottom) {
          scroll.scrollTop = scroll.scrollHeight;
        } else if (snap.totalLines > 0) {
          const ratio = Math.max(0, Math.min(1, snap.viewportStartLine / snap.totalLines));
          scroll.scrollTop = Math.round(scroll.scrollHeight * ratio);
        }
      }
      if (longPressPos && typeof longPressPos.clientX === 'number' && typeof longPressPos.clientY === 'number') {
        selectWordAtPointInPre(pre, longPressPos.clientX, longPressPos.clientY);
        updateTerminalSelectToolbar();
      }
    });
    return true;
  }

  function closeTerminalSelectOverlay(opts) {
    const ov = $('termSelectOverlay');
    const pre = $('termSelectPre');
    termSelectOpen = false;
    if (pre && typeof window.getSelection === 'function') {
      try {
        const sel = window.getSelection();
        if (sel && sel.rangeCount > 0 && ((sel.anchorNode && pre.contains(sel.anchorNode)) || (sel.focusNode && pre.contains(sel.focusNode)))) {
          sel.removeAllRanges();
        }
      } catch (_) {}
    }
    if (ov) {
      ov.classList.add('is-hidden');
      ov.setAttribute('aria-hidden', 'true');
    }
    if ($('btnSelectPTY')) $('btnSelectPTY').classList.remove('is-active');
    if ($('btnTouchSelectPTY')) $('btnTouchSelectPTY').classList.remove('is-active');
    if (opts && opts.refocus && state.profile !== 'mobile' && termCtrl && typeof termCtrl.focus === 'function') {
      termCtrl.focus();
    }
  }

  function toggleTerminalSelectOverlay() {
    if (isTermSelectOpen()) {
      closeTerminalSelectOverlay({ refocus: true });
    } else {
      openTerminalSelectOverlay(null);
    }
  }

  function ensureTerminal() {
    if (termCtrl || !window.AetherTerminal) return;
    const host = $('xtermHost');
    if (!host) return;
    termCtrl = window.AetherTerminal.create(host, {
      theme: resolveEffectiveTheme(themeMode, state.profile),
      profile: state.profile,
      caps: state.caps,
      onTouchLongPress: function (pos) {
        if (currentTab === 'console' && !isTermSelectOpen()) {
          openTerminalSelectOverlay(pos);
        }
      },
      onCopy: function (txt) {
        copyText(txt);
      },
      onStatus: function (st) {
        const dot = $('ptyStatusDot');
        const txt = $('ptyStatusText');
        const isAlive = Boolean(st && st.alive);
        if (dot) dot.className = 'pty-dot' + (isAlive ? '' : ' dead');
        if (txt) {
          const parts = [];
          if (st && st.target) parts.push(st.target);
          if (st && st.shell) parts.push(st.shell);
          if (st && st.cwd) parts.push(st.cwd);
          if (st && st.message) parts.push(st.message);
          else if (st && st.state) parts.push(st.state);
          txt.textContent = parts.join(' · ') || '未连接 · 点击「新建终端」开启会话';
        }
        renderPTYTabs();
        updateTerminalEmptyState();
      },
      onSessions: function (sessions, activeId) {
        termSessions = Array.isArray(sessions) ? sessions : [];
        if (activeId !== undefined) termActivePtyId = activeId || '';
        else if (termCtrl && typeof termCtrl.activePtyId === 'function') {
          termActivePtyId = termCtrl.activePtyId() || '';
        }
        renderPTYTabs();
        updateTerminalEmptyState();
      }
    });
    termCtrl.setProfile(state.profile, state.caps);
    updateTerminalEmptyState();
  }

  function renderPTYTabs() {
    const bar = $('ptyTabBar');
    if (!bar) return;
    clearNode(bar);
    const activeId = (termCtrl && typeof termCtrl.activePtyId === 'function' && termCtrl.activePtyId()) || termActivePtyId;

    if (!termSessions || termSessions.length === 0) {
      updateTerminalEmptyState();
      return;
    }

    termSessions.forEach(t => {
      const tabId = t.id || t.session_id || t.pty_id || '';
      const tab = document.createElement('div');
      tab.className = 'pty-tab' + (tabId === activeId ? ' active' : '');
      tab.addEventListener('click', () => {
        if (termCtrl) {
          termCtrl.attach(t.target || selectedNode, tabId);
          if (typeof termCtrl.focus === 'function') termCtrl.focus();
        }
      });
      const dot = document.createElement('span');
      dot.className = 'pty-dot' + (t.alive === false ? ' dead' : '');
      const lbl = document.createElement('span');
      lbl.textContent = `${t.target || 'local'} · ${t.shell || 'shell'}`;
      const xBtn = document.createElement('button');
      xBtn.type = 'button';
      xBtn.className = 'pty-x';
      xBtn.title = '关闭会话';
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
    updateTerminalEmptyState();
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
    updateTerminalEmptyState();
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
      updateTerminalEmptyState();
      termCtrl.fit();
      if (typeof termCtrl.focus === 'function') termCtrl.focus();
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
          grid.appendChild(createUUDeviceCard(p, 'desktop'));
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
    const fps = opts.fps || (parseInt(($('desktopFPS') && $('desktopFPS').value) || '60', 10) || 60);
    const quality = opts.quality || (parseInt(($('desktopQuality') && $('desktopQuality').value) || '72', 10) || 72);
    const maxWidth = opts.maxWidth || (parseInt(($('desktopMaxWidth') && $('desktopMaxWidth').value) || '1920', 10) || 1920);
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
      empty.className = 'empty-state chat-empty-state';
      const ns = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('width', '34');
      svg.setAttribute('height', '34');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.6');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      const p1 = document.createElementNS(ns, 'path');
      p1.setAttribute('d', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
      const p2 = document.createElementNS(ns, 'path');
      p2.setAttribute('d', 'M9 12l2 2 4-4');
      svg.appendChild(p1);
      svg.appendChild(p2);
      const tEl = document.createElement('div');
      tEl.className = 'chat-empty-title';
      tEl.textContent = tr('chat_empty_title');
      const sEl = document.createElement('div');
      sEl.className = 'chat-empty-sub';
      sEl.textContent = tr('chat_empty_sub');
      empty.appendChild(svg);
      empty.appendChild(tEl);
      empty.appendChild(sEl);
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
    const trEl = $('vpnMetricTraffic');
    if (trEl) {
      clearNode(trEl);
      trEl.classList.add('metric-traffic-pair');
      const up = document.createElement('span');
      up.className = 'metric-traffic-item';
      up.textContent = '↑ ' + formatBytes(vpn.tx_bytes);
      const down = document.createElement('span');
      down.className = 'metric-traffic-item';
      down.textContent = '↓ ' + formatBytes(vpn.rx_bytes);
      trEl.appendChild(up);
      trEl.appendChild(down);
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
        '优先选择 Real TCP 直连设备作为加密出口',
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

    // Root / VisionTCP prompt retired: zero-privilege Real TCP + UDP/TCP hole punching requires no root.
    rootPromptAutoChecked = true;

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
      btn.textContent = state.connected ? tr('btn_disconnect') : tr('btn_connect');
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
      trBadge.textContent = uiLang === 'en' ? 'Real TCP · P2P' : 'Real TCP · 双栈打洞';
      trBadge.className = 'pill pill-green';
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
      instBtn.classList.toggle('is-hidden', !(state.service && state.service.supported && !state.service.installed));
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
    const macPermBanner = $('macDesktopPermBanner');
    if (macPermBanner) {
      const dp = state.desktop_permissions;
      const needPerm = Boolean(dp && dp.supported && (!dp.screen_recording || !dp.accessibility));
      macPermBanner.classList.toggle('is-hidden', !needPerm);
      if (needPerm && $('macDesktopPermHint')) {
        $('macDesktopPermHint').textContent = dp.hint || '请在 Mac 系统设置中为 AetherMesh 开启录屏与辅助功能权限。';
      }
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
          meta.appendChild(makePill(p.scope === 'control' ? 'pill-amber' : 'pill-muted', p.scope === 'control' ? tr('tag_controlled') : (tr('owner_friend') + ':' + (p.scope || 'chat'))));
        } else {
          meta.appendChild(makePill('pill-blue', tr('tag_owned')));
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
    updateTerminalEmptyState();

    const selRoute = $('selRoute');
    if (selRoute) {
      if (selPeer) {
        const hopLabel = selPeer.direct
          ? (selPeer.lan ? tr('hop_lan') : (uiLang === 'en' ? 'Direct P2P' : '直连 P2P'))
          : (selPeer.route && selPeer.route.length ? selPeer.route.join(' → ') : tr('topo_legend_relay'));
        selRoute.textContent = selPeer.virtual_ip ? (hopLabel + ' · ' + selPeer.virtual_ip) : hopLabel;
        selRoute.className = 'pill pill-btn ' + (selPeer.direct ? 'pill-green' : 'pill-amber');
        selRoute.classList.remove('is-hidden');
      } else {
        selRoute.textContent = '';
        selRoute.classList.add('is-hidden');
      }
    }

    // Desktop Overview KPIs
    if ($('kpiConn')) {
      $('kpiConn').textContent = state.connected
        ? tr('status_online_tpl').replace('{n}', String(peers.length))
        : tr('status_offline');
    }
    if ($('kpiStatus')) {
      $('kpiStatus').textContent = (state.statusText || '') + (state.virtualIp ? ((uiLang === 'en' ? ' · VIP ' : ' · 本机 ') + state.virtualIp) : '');
    }
    if ($('agentListenCode')) $('agentListenCode').textContent = state.agentListen || '127.0.0.1:10808';
    if ($('kpiTarget')) $('kpiTarget').textContent = selectedNode || '—';
    if ($('kpiTargetSub')) {
      $('kpiTargetSub').textContent = selPeer
        ? ([selPeer.os && selPeer.arch ? (selPeer.os + '/' + selPeer.arch) : (selPeer.os || ''), selPeer.virtual_ip || '', selPeer.node_id + '.mesh'].filter(Boolean).join(' · '))
        : (uiLang === 'en' ? 'Select any device from the sidebar or topology' : '点击左侧设备列表或拓扑即可切换目标');
    }
    if ($('btnCopyMeshHost')) {
      $('btnCopyMeshHost').classList.toggle('is-hidden', !selPeer);
    }
    if ($('kpiTargetActions')) {
      $('kpiTargetActions').classList.toggle('is-hidden', !selPeer);
    }

    // Desktop Merged Stateful TUN & Agent Pill-Buttons
    const tunBtn = $('tunTopBtn');
    const tunLbl = $('tunTopLabel');
    const ovTunBtn = $('btnOverviewTun');
    if (tunBtn) {
      tunBtn.classList.toggle('is-active', Boolean(state.tunActive));
      if (tunLbl) {
        tunLbl.textContent = state.tunActive
          ? ((uiLang === 'en' ? 'TUN · ' : '网卡 · ') + (state.tunIface || 'ON'))
          : (uiLang === 'en' ? 'Virtual NIC' : '虚拟网卡');
      }
    }
    if (ovTunBtn) {
      ovTunBtn.textContent = state.tunActive ? tr('btn_tun_off') : tr('btn_tun_on');
      ovTunBtn.className = 'btn btn-xs ' + (state.tunActive ? 'btn-soft-green' : 'btn-ghost');
    }

    const agentBtn = $('agentTopBtn');
    const agentLbl = $('agentTopLabel');
    const ovAgentBtn = $('btnOverviewAgent');
    if (agentBtn) {
      agentBtn.classList.toggle('is-active', Boolean(state.agentActive));
      if (agentLbl) {
        const ex = state.agentExit || (uiLang === 'en' ? 'Direct' : '直连');
        agentLbl.textContent = state.agentActive
          ? ((uiLang === 'en' ? 'Exit · ' : '出口 · ') + ex)
          : (uiLang === 'en' ? 'Smart Exit' : '智能出口');
      }
    }
    if (ovAgentBtn) {
      ovAgentBtn.textContent = state.agentActive ? (uiLang === 'en' ? 'Stop' : '停止') : (uiLang === 'en' ? 'Start' : '开启');
      ovAgentBtn.className = 'btn btn-xs ' + (state.agentActive ? 'btn-soft-green' : 'btn-ghost');
    }
    if ($('kpiAgent')) {
      const ex = state.agentExit || (uiLang === 'en' ? 'Direct' : '直连');
      $('kpiAgent').textContent = state.agentActive
        ? ((uiLang === 'en' ? 'Active → ' : '运行中 → ') + ex)
        : (uiLang === 'en' ? 'Stopped' : '已停止');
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
      mkChip(tr('exit_direct_only'), '');
      peers.forEach(p => mkChip(p.node_id + (p.os ? ' (' + p.os + ')' : ''), p.node_id));
    }

    // Mobile VPN Panel
    renderVpnPanel(peers);

    // Topology Metrics & Device Cards & Termux Quick Card
    if ($('topoTotalCount')) $('topoTotalCount').textContent = String(peers.length);
    if ($('topoDirectCount')) $('topoDirectCount').textContent = String(peers.filter(p => p.direct).length);
    if ($('topoRelayCount')) $('topoRelayCount').textContent = String(peers.filter(p => !p.direct).length);
    if ($('topoSelfVIP')) $('topoSelfVIP').textContent = state.virtualIp || (state.connected ? '未分配' : '未连接');

    if (caps.bootstrap_seeds && $('bootstrapSeedsCard')) {
      $('bootstrapSeedsCard').classList.toggle('is-hidden', peers.length > 0);
    }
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

  /* ==================== Android 14/15/16 Predictive Back Engine ==================== */
  let lastAndroidBackIntercept = null;
  let predBackActiveTarget = null;
  let predBackSyncRaf = 0;

  function resolveAndroidBackTarget() {
    if (desktopCtrl && typeof desktopCtrl.getPredictiveBackTarget === 'function') {
      const dt = desktopCtrl.getPredictiveBackTarget();
      if (dt && dt.el) return dt;
    }
    if (isTermSelectOpen() && $('termSelectOverlay')) {
      return { kind: 'panel', el: $('termSelectOverlay'), backdropEl: null };
    }
    const sheets = ['rootPromptSheet', 'termuxSetupSheet', 'addContactSheet', 'peerUpdateSheet', 'peerSpeedtestSheet', 'deviceToolSheet'];
    for (let i = 0; i < sheets.length; i++) {
      const bd = $(sheets[i]);
      if (bd && bd.classList.contains('open')) {
        return { kind: 'sheet', el: bd.querySelector('.sheet') || bd, backdropEl: bd };
      }
    }
    const obLayer = $('onboardingLayer');
    if (obLayer && !obLayer.classList.contains('is-hidden')) {
      const onCreate = $('onboard-create') && $('onboard-create').classList.contains('active');
      const onImport = $('onboard-import') && $('onboard-import').classList.contains('active');
      if (onCreate) return { kind: 'page', el: $('onboard-create'), backdropEl: null };
      if (onImport) return { kind: 'page', el: $('onboard-import'), backdropEl: null };
      return null;
    }
    if (currentTab === 'chat' && inMobileChatRoom && $('chatRoomPane')) {
      return { kind: 'page', el: $('chatRoomPane'), backdropEl: null };
    }
    if (currentTab !== 'overview' && $('view-' + currentTab)) {
      return { kind: 'tab', el: $('view-' + currentTab), backdropEl: null };
    }
    return null;
  }

  function syncAndroidPredictiveBackState() {
    predBackSyncRaf = 0;
    const bridge = typeof window !== 'undefined' && window.AndroidBridge;
    if (!bridge || typeof bridge.setBackInterceptEnabled !== 'function') return;
    const shouldIntercept = Boolean(resolveAndroidBackTarget());
    if (shouldIntercept === lastAndroidBackIntercept) return;
    lastAndroidBackIntercept = shouldIntercept;
    try {
      bridge.setBackInterceptEnabled(shouldIntercept);
    } catch (_) {}
  }

  function scheduleAndroidPredictiveBackSync() {
    if (predBackActiveTarget || predBackSyncRaf) return;
    if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
      predBackSyncRaf = window.requestAnimationFrame(syncAndroidPredictiveBackState);
    } else {
      syncAndroidPredictiveBackState();
    }
  }

  window.__aetherSyncPredictiveBack = function () {
    lastAndroidBackIntercept = null;
    syncAndroidPredictiveBackState();
  };

  function clearPredictiveBackInlineStyles(target, withRebound) {
    if (!target || !target.el) return;
    const el = target.el;
    const bd = target.backdropEl;
    el.classList.remove('pred-back-scrubbing');
    if (bd) bd.classList.remove('pred-back-scrubbing');
    if (withRebound) {
      el.classList.add('pred-back-rebound');
      if (bd) bd.classList.add('pred-back-rebound');
      setTimeout(() => {
        el.classList.remove('pred-back-rebound');
        if (bd) bd.classList.remove('pred-back-rebound');
      }, 220);
    } else {
      el.classList.remove('pred-back-rebound');
      if (bd) bd.classList.remove('pred-back-rebound');
    }
    el.style.transform = '';
    el.style.opacity = '';
    el.style.borderRadius = '';
    if (bd) bd.style.opacity = '';
  }

  window.__aetherOnPredictiveBack = function (phase, progress, edge) {
    if (phase === 'cancel') {
      if (predBackActiveTarget) {
        clearPredictiveBackInlineStyles(predBackActiveTarget, true);
        predBackActiveTarget = null;
      }
      scheduleAndroidPredictiveBackSync();
      return;
    }
    if (phase === 'start' || !predBackActiveTarget) {
      if (predBackActiveTarget) {
        clearPredictiveBackInlineStyles(predBackActiveTarget, false);
      }
      predBackActiveTarget = resolveAndroidBackTarget();
    }
    if (!predBackActiveTarget || !predBackActiveTarget.el) return;

    const p = Math.max(0, Math.min(1, Number(progress) || 0));
    // Material 3 predictive gesture deceleration curve
    const eased = 1 - Math.pow(1 - p, 2.2);
    // EDGE_LEFT (0) nudges right (+1); EDGE_RIGHT (1) nudges left (-1)
    const dir = Number(edge) === 1 ? -1 : 1;
    const el = predBackActiveTarget.el;
    const bd = predBackActiveTarget.backdropEl;

    el.classList.remove('pred-back-rebound');
    el.classList.add('pred-back-scrubbing');
    if (bd) {
      bd.classList.remove('pred-back-rebound');
      bd.classList.add('pred-back-scrubbing');
    }

    if (predBackActiveTarget.kind === 'sheet') {
      const dx = (dir * 16 * eased).toFixed(1);
      const dy = (76 * eased).toFixed(1);
      const sc = (1 - 0.05 * eased).toFixed(4);
      el.style.transform = `translate3d(${dx}px, ${dy}px, 0) scale(${sc})`;
      if (bd) bd.style.opacity = (1 - 0.45 * eased).toFixed(3);
    } else {
      const dx = (dir * 22 * eased).toFixed(1);
      const sc = (1 - 0.055 * eased).toFixed(4);
      el.style.transform = `translate3d(${dx}px, 0, 0) scale(${sc})`;
      el.style.opacity = (1 - 0.16 * eased).toFixed(3);
      el.style.borderRadius = `${(18 * eased).toFixed(1)}px`;
    }
  };

  window.__aetherCommitPredictiveBack = function () {
    if (predBackActiveTarget) {
      clearPredictiveBackInlineStyles(predBackActiveTarget, false);
      predBackActiveTarget = null;
    }
    const handled = window.handleAndroidBack();
    scheduleAndroidPredictiveBackSync();
    return handled;
  };

  window.handleAndroidBack = function () {
    if (desktopCtrl && desktopCtrl.handleBack()) {
      return true;
    }
    if (isTermSelectOpen()) {
      closeTerminalSelectOverlay();
      return true;
    }
    const sheets = ['rootPromptSheet', 'termuxSetupSheet', 'addContactSheet', 'peerUpdateSheet', 'peerSpeedtestSheet', 'deviceToolSheet'];
    for (let i = 0; i < sheets.length; i++) {
      const el = $(sheets[i]);
      if (el && el.classList.contains('open')) {
        if (sheets[i] === 'rootPromptSheet') {
          dismissRootPrompt(false);
        } else {
          if (sheets[i] === 'peerUpdateSheet') {
            stopPeerUpdatePolling();
          } else if (sheets[i] === 'peerSpeedtestSheet') {
            stopPeerSpeedtestPolling();
            if (peerSpdRunning && peerSpdJobId) {
              API.cancelPeerSpeedtest(peerSpdJobId).catch(() => {});
            }
            peerSpdRunning = false;
            peerSpdJobId = '';
          }
          closeModal(sheets[i]);
        }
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
      scheduleAndroidPredictiveBackSync();
      return true;
    }
    scheduleAndroidPredictiveBackSync();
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
    if ($('btnOverviewTun')) $('btnOverviewTun').addEventListener('click', toggleTUNQuick);
    if ($('agentTopBtn')) $('agentTopBtn').addEventListener('click', toggleAgentQuick);
    if ($('btnOverviewAgent')) $('btnOverviewAgent').addEventListener('click', toggleAgentQuick);
    if ($('topbarVipPill')) {
      $('topbarVipPill').addEventListener('click', () => {
        if (state.virtualIp) copyText(state.virtualIp);
      });
    }
    if ($('selRoute')) {
      $('selRoute').addEventListener('click', () => {
        const p = (state.peers || []).find(x => x.node_id === selectedNode);
        if (p && p.virtual_ip) copyText(p.virtual_ip);
      });
    }
    if ($('vpnTopPill')) $('vpnTopPill').addEventListener('click', () => switchTab('overview'));
    if ($('btnQuickFiles')) $('btnQuickFiles').addEventListener('click', () => openFileTransfer(selectedNode));
    if ($('btnToolClose')) $('btnToolClose').addEventListener('click', () => closeModal('deviceToolSheet'));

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
    if ($('btnEmptyOpenPTY')) $('btnEmptyOpenPTY').addEventListener('click', () => openInteractiveTerminal());
    if ($('xtermHost')) {
      $('xtermHost').addEventListener('click', () => {
        if (isTermSelectOpen()) return;
        if (termCtrl && typeof termCtrl.focus === 'function') termCtrl.focus();
      });
    }
    if ($('btnSelectPTY')) {
      $('btnSelectPTY').addEventListener('click', () => toggleTerminalSelectOverlay());
    }
    if ($('btnTermCopySel')) {
      $('btnTermCopySel').addEventListener('click', async () => {
        const sel = getTermSelectOverlayText();
        if (!sel) {
          toast('请先拖动选择文字，或点击「复制当前屏」');
          return;
        }
        await copyText(sel);
        closeTerminalSelectOverlay();
      });
    }
    if ($('btnTermCopyScreen')) {
      $('btnTermCopyScreen').addEventListener('click', async () => {
        const txt = (termSelectLastSnap && (termSelectLastSnap.viewportText || termSelectLastSnap.fullText)) || '';
        if (!txt) {
          toast('当前屏无可复制文字');
          return;
        }
        await copyText(txt);
        closeTerminalSelectOverlay();
      });
    }
    if ($('btnTermSelectAll')) {
      $('btnTermSelectAll').addEventListener('click', () => {
        const pre = $('termSelectPre');
        if (!pre || typeof window.getSelection !== 'function') return;
        const range = document.createRange();
        range.selectNodeContents(pre);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
        updateTerminalSelectToolbar();
      });
    }
    if ($('btnTermExitSelect')) {
      $('btnTermExitSelect').addEventListener('click', () => closeTerminalSelectOverlay({ refocus: true }));
    }
    document.addEventListener('selectionchange', () => {
      if (isTermSelectOpen()) updateTerminalSelectToolbar();
    });
    document.addEventListener('keydown', ev => {
      if (ev.key === 'Escape' && isTermSelectOpen()) {
        ev.preventDefault();
        closeTerminalSelectOverlay({ refocus: true });
      }
    });
    if ($('btnOpenTermuxWizardFromConsole')) $('btnOpenTermuxWizardFromConsole').addEventListener('click', openTermuxSetupSheet);
    if ($('btnReconnectPTY')) {
      $('btnReconnectPTY').addEventListener('click', () => {
        closeTerminalSelectOverlay();
        const pid = (termCtrl && typeof termCtrl.activePtyId === 'function' && termCtrl.activePtyId()) || termActivePtyId;
        if (termCtrl && state.caps.terminal_ws && pid) {
          termCtrl.attach(($('ptyTargetSelect') && $('ptyTargetSelect').value) || selectedNode, pid)
            .then(() => {
              renderPTYTabs();
              if (typeof termCtrl.focus === 'function') termCtrl.focus();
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
        closeTerminalSelectOverlay();
        if (termCtrl && typeof termCtrl.clear === 'function') termCtrl.clear();
        else if (termCtrl) termCtrl.sendCtrl('ctrl+l');
        if (termCtrl && typeof termCtrl.focus === 'function') termCtrl.focus();
      });
    }

    document.querySelectorAll('#termTouchKeys .term-key-btn').forEach(btn => {
      btn.addEventListener('mousedown', ev => ev.preventDefault());
      btn.addEventListener('click', async () => {
        const action = btn.getAttribute('data-action');
        if (action === 'select') {
          toggleTerminalSelectOverlay();
          return;
        }
        if (action === 'copy') {
          if (isTermSelectOpen()) {
            const sel = getTermSelectOverlayText();
            const txt = sel || (termSelectLastSnap && (termSelectLastSnap.viewportText || termSelectLastSnap.fullText)) || '';
            if (txt) {
              await copyText(txt);
              closeTerminalSelectOverlay();
            } else {
              toast('无可复制内容');
            }
            return;
          }
          if (termCtrl && typeof termCtrl.hasSelection === 'function' && termCtrl.hasSelection()) {
            const sel = termCtrl.getSelection();
            if (sel) {
              await copyText(sel);
              termCtrl.clearSelection();
              return;
            }
          }
          openTerminalSelectOverlay(null);
          return;
        }
        if (!termCtrl || !termCtrl.isOpen()) return toast('终端尚未连接');
        if (isTermSelectOpen()) closeTerminalSelectOverlay();
        const ctrl = btn.getAttribute('data-ctrl');
        const txt = btn.getAttribute('data-text');
        if (ctrl) termCtrl.sendCtrl(ctrl);
        else if (txt) termCtrl.sendText(txt);
        if (typeof termCtrl.focus === 'function') termCtrl.focus();
      });
    });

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
    if ($('btnGrantMacDesktopPerm')) {
      $('btnGrantMacDesktopPerm').addEventListener('click', async () => {
        try {
          if (API && typeof API.requestDesktopPermissions === 'function') {
            const res = await API.requestDesktopPermissions(true);
            const dp = res && res.desktop_permissions;
            if (dp && dp.screen_recording && dp.accessibility) {
              toast('Mac 录屏与辅助功能权限均已就绪');
            } else {
              toast('已打开 macOS 系统隐私设置，请勾选 AetherMesh 后重启应用');
            }
            await refreshState();
          }
        } catch (err) {
          toast('请求权限失败：' + errMsg(err));
        }
      });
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
    if ($('btnToolSpeedtest')) {
      $('btnToolSpeedtest').addEventListener('click', () => {
        const peer = (state.peers || []).find(p => p.node_id === activeToolTarget) || { node_id: activeToolTarget };
        openPeerSpeedtestSheet(peer);
      });
    }
    if ($('btnToolPeerUpdate')) {
      $('btnToolPeerUpdate').addEventListener('click', () => {
        const peer = (state.peers || []).find(p => p.node_id === activeToolTarget) || { node_id: activeToolTarget };
        openPeerUpdateSheet(peer);
      });
    }
    if ($('btnPeerSpdClose')) {
      $('btnPeerSpdClose').addEventListener('click', () => {
        stopPeerSpeedtestPolling();
        if (peerSpdRunning && peerSpdJobId) {
          API.cancelPeerSpeedtest(peerSpdJobId).catch(() => {});
          peerSpdRunning = false;
          peerSpdJobId = '';
        }
        closeModal('peerSpeedtestSheet');
      });
    }
    if ($('btnPeerSpdStart')) {
      $('btnPeerSpdStart').addEventListener('click', startPeerSpeedtestRun);
    }
    if ($('winBtnMin')) {
      $('winBtnMin').addEventListener('click', () => {
        if (typeof window.__aetherWinMin === 'function') window.__aetherWinMin();
      });
    }
    if ($('winBtnMax')) {
      $('winBtnMax').addEventListener('click', () => {
        if (typeof window.__aetherWinMax === 'function') window.__aetherWinMax();
      });
    }
    if ($('winBtnClose')) {
      $('winBtnClose').addEventListener('click', () => {
        if (typeof window.__aetherWinClose === 'function') window.__aetherWinClose();
      });
    }
    (function syncWinFramelessFlags() {
      try {
        const qp = new URLSearchParams(window.location.search || '');
        if (window.__AETHER_WIN_FRAMELESS || qp.get('win_frameless') === '1') {
          document.documentElement.dataset.winFrameless = '1';
        }
        if (window.__AETHER_WIN_ACRYLIC || qp.get('win_acrylic') === '1') {
          document.documentElement.dataset.winMica = '1';
        }
      } catch (_) {}
    })();
    window.__aetherOnWinMaxChange = function(isMax) {
      document.documentElement.dataset.winMaximized = isMax ? '1' : '0';
      const glyph = $('winMaxGlyph');
      const btn = $('winBtnMax');
      if (glyph) glyph.textContent = isMax ? '\uE923' : '\uE922';
      if (btn) btn.title = isMax ? '向下还原' : '最大化';
    };
    window.addEventListener('blur', () => {
      if (document.documentElement.dataset.winFrameless === '1') {
        document.documentElement.dataset.winBlur = '1';
      }
    });
    window.addEventListener('focus', () => {
      delete document.documentElement.dataset.winBlur;
    });
    document.querySelectorAll('#peerSpdDurationGroup [data-spd-dur]').forEach(btn => {
      btn.addEventListener('click', () => {
        if (peerSpdRunning) return;
        peerSpdDurationSec = Number(btn.getAttribute('data-spd-dur')) || 5;
        updatePeerSpeedtestControlButtons();
      });
    });
    document.querySelectorAll('#peerSpdStreamsGroup [data-spd-streams]').forEach(btn => {
      btn.addEventListener('click', () => {
        if (peerSpdRunning) return;
        peerSpdStreams = Number(btn.getAttribute('data-spd-streams')) || 4;
        updatePeerSpeedtestControlButtons();
      });
    });
    if ($('btnPeerUpdClose')) {
      $('btnPeerUpdClose').addEventListener('click', () => {
        stopPeerUpdatePolling();
        closeModal('peerUpdateSheet');
      });
    }
    if ($('btnPeerUpdRescan')) {
      $('btnPeerUpdRescan').addEventListener('click', () => {
        if (!peerUpdRunning) refreshLocalUpdatePackage();
      });
    }
    if ($('btnPeerUpdPickFile') && $('peerUpdFileInput')) {
      $('btnPeerUpdPickFile').addEventListener('click', () => {
        if (!peerUpdRunning) $('peerUpdFileInput').click();
      });
      $('peerUpdFileInput').addEventListener('change', ev => {
        const f = ev.target && ev.target.files && ev.target.files[0];
        if (f) {
          peerUpdCustomFile = f;
          renderPeerUpdatePkgUI();
        }
      });
    }
    if ($('btnPeerUpdStart')) {
      $('btnPeerUpdStart').addEventListener('click', startPeerUpdatePush);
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

    let liveResizeClearTimer = null;
    window.addEventListener('resize', () => {
      const root = document.documentElement;
      if (root && root.dataset) {
        root.dataset.resizing = '1';
      }
      if (liveResizeClearTimer) clearTimeout(liveResizeClearTimer);
      liveResizeClearTimer = setTimeout(() => {
        liveResizeClearTimer = null;
        if (root && root.dataset) {
          delete root.dataset.resizing;
        }
      }, 110);
    }, { passive: true });
  }

  function init() {
    ensureDesktop();
    bindEvents();
    applyCapabilities();
    applyLanguage(uiLang, false);
    if (typeof MutationObserver === 'function' && document.body) {
      const backMo = new MutationObserver(scheduleAndroidPredictiveBackSync);
      backMo.observe(document.body, { attributes: true, attributeFilter: ['class'], subtree: true });
    }
    scheduleAndroidPredictiveBackSync();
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
