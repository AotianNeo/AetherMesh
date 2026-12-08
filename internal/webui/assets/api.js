(function (global) {
  'use strict';

  var DESKTOP_DEFAULT_CAPS = {
    terminal_ws: true,
    terminal_poll: false,
    remote_desktop: true,
    file_transfer: true,
    daemon_service: true,
    dock_replay: true,
    tun_desktop: true,
    mobile_vpn: false,
    mobile_root_prompt: false,
    termux_wizard: false,
    bootstrap_seeds: false,
    contacts_manager: false,
    account_onboarding: false,
    account_session: true,
    chat: true,
    topology: true
  };

  var MOBILE_DEFAULT_CAPS = {
    terminal_ws: false,
    terminal_poll: true,
    remote_desktop: true,
    file_transfer: true,
    daemon_service: false,
    dock_replay: false,
    tun_desktop: false,
    mobile_vpn: true,
    mobile_root_prompt: false,
    termux_wizard: true,
    bootstrap_seeds: true,
    contacts_manager: true,
    account_onboarding: true,
    account_session: false,
    chat: true,
    topology: true
  };

  var memToken = '';
  var currentProfile = '';
  var lastState = null;

  function safeSessionGet(key) {
    try {
      if (typeof sessionStorage !== 'undefined' && sessionStorage) {
        return sessionStorage.getItem(key) || '';
      }
    } catch (_) {}
    return '';
  }

  function safeSessionSet(key, val) {
    try {
      if (typeof sessionStorage !== 'undefined' && sessionStorage) {
        if (val) {
          sessionStorage.setItem(key, val);
        } else {
          sessionStorage.removeItem(key);
        }
      }
    } catch (_) {}
  }

  function readCookie(name) {
    try {
      if (typeof document === 'undefined' || !document.cookie) return '';
      var parts = document.cookie.split(';');
      var prefix = name + '=';
      for (var i = 0; i < parts.length; i++) {
        var part = parts[i].trim();
        if (part.indexOf(prefix) === 0) {
          return decodeURIComponent(part.slice(prefix.length));
        }
      }
    } catch (_) {}
    return '';
  }

  function readQueryToken() {
    try {
      if (typeof location === 'undefined' || !location.search) return '';
      var params = new URLSearchParams(location.search);
      return (params.get('token') || '').trim();
    } catch (_) {}
    return '';
  }

  function setToken(tok) {
    var clean = tok == null ? '' : String(tok).trim();
    memToken = clean;
    safeSessionSet('aether_token', clean);
    if (!clean) {
      safeSessionSet('aether_mobile_token', '');
    }
    return clean;
  }

  function getToken() {
    if (memToken) return memToken;

    var urlTok = readQueryToken();
    if (urlTok) {
      setToken(urlTok);
      return urlTok;
    }

    if (typeof global.__AETHER_TOKEN__ === 'string' && global.__AETHER_TOKEN__.trim()) {
      return global.__AETHER_TOKEN__.trim();
    }

    var desktopCookie = readCookie('aether_token');
    if (desktopCookie) return desktopCookie;

    var mobileCookie = readCookie('aether_mobile_token');
    if (mobileCookie) return mobileCookie;

    return safeSessionGet('aether_token') || safeSessionGet('aether_mobile_token') || '';
  }

  function androidBridge() {
    if (global.AndroidBridge) return global.AndroidBridge;
    if (global.AetherAndroid) return global.AetherAndroid;
    return null;
  }

  function iosBridge() {
    var mh = global.webkit && global.webkit.messageHandlers;
    if (!mh) return null;
    return mh.aetherBridge || mh.aetherIOS || null;
  }

  function isAndroidNative() {
    return Boolean(androidBridge());
  }

  function isIOSNative() {
    return Boolean(iosBridge());
  }

  function getProfile() {
    if (currentProfile === 'mobile' || currentProfile === 'desktop') {
      return currentProfile;
    }
    if (readCookie('aether_mobile_token') || isAndroidNative() || isIOSNative()) {
      return 'mobile';
    }
    return 'desktop';
  }

  async function request(method, path, body) {
    if (path === undefined && typeof method === 'string' && method.charAt(0) === '/') {
      path = method;
      method = body !== undefined ? 'POST' : 'GET';
    }
    var m = String(method || (body !== undefined ? 'POST' : 'GET')).toUpperCase();
    var headers = { Accept: 'application/json' };
    var tok = getToken();
    if (tok) {
      headers['X-Aether-Token'] = tok;
    }

    var opts = {
      method: m,
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store'
    };

    if (m !== 'GET' && m !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      if (body === undefined) {
        opts.body = '{}';
      } else if (typeof body === 'string') {
        opts.body = body;
      } else {
        opts.body = JSON.stringify(body);
      }
    }

    var res = await fetch(path, opts);
    var rawText = await res.text();
    var data = {};
    if (rawText) {
      try {
        data = JSON.parse(rawText);
      } catch (parseErr) {
        if (!res.ok) {
          var httpErr = new Error(rawText.trim() || ('HTTP ' + res.status));
          httpErr.status = res.status;
          throw httpErr;
        }
        var jsonErr = new Error('响应 JSON 解析失败 (' + path + ')');
        jsonErr.status = res.status;
        jsonErr.cause = parseErr;
        throw jsonErr;
      }
    }

    if (!res.ok) {
      var errMsg = (data && typeof data === 'object' && (data.error || data.message)) || rawText.trim() || ('HTTP ' + res.status);
      var reqErr = new Error(String(errMsg));
      reqErr.status = res.status;
      reqErr.data = data;
      throw reqErr;
    }

    if (data && typeof data === 'object' && typeof data.error === 'string' && data.error) {
      var appErr = new Error(data.error);
      appErr.status = res.status;
      appErr.data = data;
      throw appErr;
    }

    return data;
  }

  function normalizePeer(p) {
    p = p || {};
    return {
      node_id: p.node_id || '',
      virtual_ip: p.virtual_ip || '',
      direct: Boolean(p.direct),
      lan: Boolean(p.lan),
      hops: Number(p.hops || 0),
      next_hop: p.next_hop || '',
      route: Array.isArray(p.route) ? p.route.slice() : [],
      transport: p.transport || '',
      remote_addr: p.remote_addr || '',
      os: p.os || '',
      arch: p.arch || '',
      is_admin: Boolean(p.is_admin),
      can_relay: Boolean(p.can_relay),
      friend: Boolean(p.friend),
      scope: p.scope || '',
      display_neighbors: Array.isArray(p.display_neighbors)
        ? p.display_neighbors.slice()
        : (Array.isArray(p.neighbors) ? p.neighbors.slice() : []),
      account_id: p.account_id || '',
      last_seen: p.last_seen || ''
    };
  }

  function buildCaps(profile, rawCaps) {
    var base = profile === 'mobile' ? MOBILE_DEFAULT_CAPS : DESKTOP_DEFAULT_CAPS;
    var out = {};
    var k;
    for (k in base) {
      if (Object.prototype.hasOwnProperty.call(base, k)) {
        out[k] = base[k];
      }
    }
    if (rawCaps && typeof rawCaps === 'object') {
      for (k in rawCaps) {
        if (Object.prototype.hasOwnProperty.call(rawCaps, k)) {
          out[k] = Boolean(rawCaps[k]);
        }
      }
    }
    return out;
  }

  function normalizeState(raw) {
    raw = raw && typeof raw === 'object' ? raw : {};
    var inferred = (raw.vpn !== undefined || raw.has_account !== undefined) ? 'mobile' : 'desktop';
    var profile = (typeof raw.ui_profile === 'string' && raw.ui_profile) ? raw.ui_profile : inferred;
    currentProfile = profile;

    var caps = buildCaps(profile, raw.ui_capabilities);
    var peers = Array.isArray(raw.peers) ? raw.peers.map(normalizePeer) : [];
    var chat = Array.isArray(raw.chats) ? raw.chats : (Array.isArray(raw.chat) ? raw.chat : []);
    var contacts = Array.isArray(raw.contacts) ? raw.contacts : [];
    var bootstrapAddrs = Array.isArray(raw.bootstrap_addrs) ? raw.bootstrap_addrs : [];

    var nodeId = raw.node_id || '';
    var displayName = raw.display_name || (raw.config && raw.config.node_name) || nodeId || '';
    var virtualIp = raw.virtual_ip || (raw.vpn && raw.vpn.virtual_ip) || '';
    var accountId = raw.account_id || raw.session_id || '';
    var hasAccount = raw.has_account !== undefined
      ? Boolean(raw.has_account)
      : Boolean(accountId || raw.has_session_mnemonic || (raw.config && raw.config.has_user_key));
    var hasMnemonic = raw.has_session_mnemonic !== undefined
      ? Boolean(raw.has_session_mnemonic)
      : Boolean(raw.has_account);

    var tun = raw.tun !== undefined
      ? raw.tun
      : ((raw.tun_active !== undefined || raw.tun_iface !== undefined)
        ? {
            active: Boolean(raw.tun_active),
            iface: raw.tun_iface || '',
            virtual_ip: raw.virtual_ip || ''
          }
        : null);

    var localPeer = {
      node_id: nodeId,
      display_name: displayName,
      account_id: accountId,
      virtual_ip: virtualIp,
      connected: Boolean(raw.connected),
      visiontcp_supported: Boolean(raw.visiontcp_supported),
      running_as_root: Boolean(raw.running_as_root),
      platform: raw.platform || '',
      tun_active: Boolean(raw.tun_active || (tun && tun.active)),
      tun_iface: raw.tun_iface || (tun && tun.iface) || ''
    };

    var normalized = {
      raw: raw,
      profile: profile,
      caps: caps,
      connected: Boolean(raw.connected),
      nodeId: nodeId,
      routeId: raw.route_id || '',
      displayName: displayName,
      virtualIp: virtualIp,
      accountId: accountId,
      hasAccount: hasAccount,
      hasMnemonic: hasMnemonic,
      statusText: raw.status || '',
      peers: peers,
      chat: chat,
      contacts: contacts,
      vpn: raw.vpn !== undefined ? raw.vpn : null,
      bootstrapAddrs: bootstrapAddrs,
      service: raw.service !== undefined ? raw.service : null,
      tun: tun,
      tunActive: Boolean(raw.tun_active || (tun && tun.active)),
      tunIface: raw.tun_iface || (tun && tun.iface) || '',
      agentActive: Boolean(raw.agent_active),
      agentListen: raw.agent_listen || (raw.config && raw.config.agent_listen) || '127.0.0.1:10808',
      agentExit: raw.agent_exit || (raw.config && raw.config.agent_exit) || '',
      backendUpgradeNeeded: Boolean(raw.backend_upgrade_needed),
      backendBuildHash: raw.backend_build_hash || '',
      frontendBuildHash: raw.frontend_build_hash || '',
      daemonFeatureVersion: Number(raw.daemon_feature_version || 0),
      runningAsRoot: Boolean(raw.running_as_root),
      visionTCPSupported: Boolean(raw.visiontcp_supported),
      visiontcpHint: raw.visiontcp_hint || '',
      visionTCPHint: raw.visiontcp_hint || '',
      termux: raw.termux !== undefined ? raw.termux : null,
      platform: raw.platform || '',
      config: raw.config !== undefined ? raw.config : null,
      localPeer: localPeer
    };

    lastState = normalized;
    return normalized;
  }

  async function fetchState() {
    var raw = await request('GET', '/api/state');
    return normalizeState(raw);
  }

  /* Account & Mnemonic */
  async function previewMnemonic(mnemonicOrOpts) {
    if (typeof mnemonicOrOpts === 'string' || (mnemonicOrOpts && typeof mnemonicOrOpts.mnemonic === 'string')) {
      var phrase = typeof mnemonicOrOpts === 'string' ? mnemonicOrOpts : mnemonicOrOpts.mnemonic;
      try {
        return await request('POST', '/api/account/preview-mnemonic', { mnemonic: String(phrase || '') });
      } catch (err) {
        if (err && err.data && typeof err.data === 'object') {
          return {
            valid: Boolean(err.data.valid),
            account_id: err.data.account_id || '',
            error: err.message
          };
        }
        return { valid: false, account_id: '', error: err ? err.message : '助记词校验失败' };
      }
    }
    var displayName = (mnemonicOrOpts && mnemonicOrOpts.display_name) || 'AetherPhone';
    if (getProfile() === 'mobile') {
      return await request('POST', '/api/account/create', { display_name: displayName, connect: false });
    }
    return await request('POST', '/api/session/create', { display_name: displayName });
  }

  async function createAccount(displayName, optsOrMnemonic) {
    var name = displayName;
    var phrase = '';
    var shouldConnect = true;

    if (displayName && typeof displayName === 'object') {
      name = displayName.display_name || displayName.displayName || '';
      phrase = displayName.mnemonic || '';
      if (displayName.connect !== undefined) {
        shouldConnect = Boolean(displayName.connect);
      }
    } else if (typeof optsOrMnemonic === 'string') {
      phrase = optsOrMnemonic;
    } else if (optsOrMnemonic && typeof optsOrMnemonic === 'object') {
      phrase = optsOrMnemonic.mnemonic || '';
      if (optsOrMnemonic.connect !== undefined) {
        shouldConnect = Boolean(optsOrMnemonic.connect);
      }
    }

    name = String(name || '').trim();
    phrase = String(phrase || '').trim();

    if (getProfile() === 'mobile') {
      if (phrase) {
        return await request('POST', '/api/account/import', {
          mnemonic: phrase,
          display_name: name || 'AetherPhone',
          connect: shouldConnect
        });
      }
      return await request('POST', '/api/account/create', {
        display_name: name || 'AetherPhone',
        connect: shouldConnect
      });
    }

    if (phrase) {
      return await request('POST', '/api/session/import', {
        mnemonic: phrase,
        display_name: name
      });
    }
    return await request('POST', '/api/session/create', {
      display_name: name
    });
  }

  async function importAccount(displayName, secret) {
    var name = displayName;
    var sec = secret;
    if (displayName && typeof displayName === 'object') {
      name = displayName.display_name || displayName.displayName || '';
      sec = displayName.secret || displayName.mnemonic || displayName.user_key || '';
    }
    name = String(name || '').trim();
    sec = String(sec || '').trim();

    if (getProfile() === 'mobile') {
      return await request('POST', '/api/account/import', {
        mnemonic: sec,
        display_name: name || 'AetherPhone',
        connect: true
      });
    }

    var words = sec.split(/\s+/).filter(Boolean);
    if (words.length === 12 || words.length === 24) {
      return await request('POST', '/api/session/import', {
        mnemonic: words.join(' '),
        display_name: name
      });
    }
    var st = lastState || await fetchState().catch(function () { return null; });
    var baseCfg = (st && st.config) ? Object.assign({}, st.config) : {};
    baseCfg.user_key = sec;
    if (name) baseCfg.node_name = name;
    return await request('POST', '/api/connect', baseCfg);
  }

  async function fetchMnemonic() {
    if (getProfile() === 'mobile') {
      return await request('GET', '/api/account/mnemonic');
    }
    return await request('GET', '/api/session/mnemonic');
  }

  async function updateProfile(displayName) {
    var name = String(displayName || '').trim();
    if (getProfile() === 'mobile') {
      return await request('POST', '/api/account/profile', { display_name: name });
    }
    var st = lastState || await fetchState();
    var cfg = Object.assign({}, (st && st.config) || {}, { node_name: name });
    return await request('POST', '/api/connect', cfg);
  }

  async function logoutAccount() {
    if (getProfile() === 'mobile') {
      try {
        await nativeVpnToggle(false, { skipConfigure: true });
      } catch (_) {}
      return await request('POST', '/api/account/logout', {});
    }
    return await request('POST', '/api/disconnect', {});
  }

  /* Desktop Connection & Services */
  async function connect(cfg) {
    return await request('POST', '/api/connect', cfg || {});
  }

  async function disconnect() {
    return await request('POST', '/api/disconnect', {});
  }

  async function updateAgent(cfg) {
    return await request('POST', '/api/agent', cfg || {});
  }

  async function toggleDesktopTun(enabled) {
    return await request('POST', '/api/tun', { action: enabled ? 'start' : 'stop' });
  }

  async function installService() {
    return await request('POST', '/api/service/install', {});
  }

  async function upgradeService() {
    return await request('POST', '/api/service/upgrade', {});
  }

  async function uninstallService() {
    return await request('POST', '/api/service/uninstall', {});
  }

  async function replayDock() {
    var mh = global.webkit && global.webkit.messageHandlers;
    if (mh && mh.replayDock && typeof mh.replayDock.postMessage === 'function') {
      mh.replayDock.postMessage(null);
      return { ok: true, native: true };
    }
    return await request('POST', '/api/dock/replay', {});
  }

  /* Mobile VPN / Bootstrap / Contacts / Termux */
  async function configureVPN(mode, exitPeer, enabled) {
    var payload;
    if (mode && typeof mode === 'object') {
      payload = Object.assign({}, mode);
    } else {
      payload = {};
      if (mode !== undefined && mode !== null && mode !== '') {
        payload.mode = String(mode);
      }
      if (exitPeer !== undefined && exitPeer !== null && exitPeer !== '') {
        payload.exit_peer = String(exitPeer);
      }
      if (enabled !== undefined) {
        payload.enabled = Boolean(enabled);
      }
    }
    return await request('POST', '/api/vpn/configure', payload);
  }

  async function probeVPN() {
    return await request('POST', '/api/vpn/probe', {});
  }

  async function configureBootstrap(addrs) {
    var payload;
    if (Array.isArray(addrs)) {
      payload = { bootstrap_addrs: addrs };
    } else if (typeof addrs === 'string') {
      payload = { raw: addrs };
    } else if (addrs && typeof addrs === 'object') {
      payload = addrs;
    } else {
      payload = { raw: '' };
    }
    return await request('POST', '/api/bootstrap/configure', payload);
  }

  async function addContact(accountId, alias, scope) {
    return await request('POST', '/api/contacts/add', {
      account_id: String(accountId || '').trim(),
      alias: String(alias || '').trim(),
      scope: String(scope || 'chat').trim() || 'chat'
    });
  }

  async function removeContact(accountId) {
    return await request('POST', '/api/contacts/remove', {
      account_id: String(accountId || '').trim()
    });
  }

  async function fetchTermuxStatus() {
    return await request('GET', '/api/termux/status');
  }

  async function configureTermux(cfg) {
    return await request('POST', '/api/termux/configure', cfg || {});
  }

  /* Common Capabilities */
  async function sendChat(target, text) {
    var payload = { target: String(target || '').trim(), text: String(text || '') };
    if (getProfile() === 'mobile') {
      return await request('POST', '/api/chat/send', payload);
    }
    try {
      return await request('POST', '/api/chat', payload);
    } catch (err) {
      if (err && err.status === 404) {
        return await request('POST', '/api/chat/send', payload);
      }
      throw err;
    }
  }

  async function execCommand(target, command) {
    var r = await request('POST', '/api/exec', {
      target: String(target || '').trim(),
      command: String(command || '')
    });
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    return {
      via: (r && r.via) || '',
      exit_code: inner.exit_code !== undefined ? Number(inner.exit_code) : 0,
      stdout: inner.stdout || '',
      stderr: inner.stderr || '',
      duration_ms: inner.duration_ms || 0,
      result: inner,
      raw: r
    };
  }

  async function fetchSysInfo(target) {
    return await request('POST', '/api/sysinfo', { target: String(target || '').trim() });
  }

  /* Remote Desktop & File Transfer */
  async function startDesktop(target, opts) {
    opts = opts || {};
    var payload = {
      target: String(target || '').trim(),
      fps: Number(opts.fps || 60),
      quality: Number(opts.quality || 72),
      max_width: Number(opts.max_width || opts.maxWidth || 1920),
      view_only: Boolean(opts.view_only !== undefined ? opts.view_only : opts.viewOnly)
    };
    if (opts.codec) {
      payload.codec = String(opts.codec);
    }
    if (opts.bitrate_kbps || opts.bitrateKbps) {
      payload.bitrate_kbps = Number(opts.bitrate_kbps || opts.bitrateKbps);
    }
    if (opts.show_cursor !== undefined || opts.showCursor !== undefined) {
      payload.show_cursor = Boolean(opts.show_cursor !== undefined ? opts.show_cursor : opts.showCursor);
    }
    var r = await request('POST', '/api/desktop/start', payload);
    var sess = (r && r.session && typeof r.session === 'object') ? r.session : (r || {});
    var sid = sess.session_id || sess.id || (r && r.session_id) || '';
    var width = Number(sess.width || (r && r.width) || 0);
    var height = Number(sess.height || (r && r.height) || 0);
    var viewOnly = sess.view_only !== undefined
      ? Boolean(sess.view_only)
      : (r && r.view_only !== undefined ? Boolean(r.view_only) : payload.view_only);
    return {
      ok: r && r.ok !== undefined ? Boolean(r.ok) : true,
      session_id: sid,
      width: width,
      height: height,
      view_only: viewOnly,
      via: (r && r.via) || '',
      session: {
        session_id: sid,
        width: width,
        height: height,
        view_only: viewOnly
      },
      raw: r
    };
  }

  async function stopDesktop(target, sessionId) {
    var payload = { target: String(target || '').trim() };
    if (sessionId) {
      payload.session_id = String(sessionId);
    }
    return await request('POST', '/api/desktop/stop', payload);
  }

  async function sendDesktopInput(target, sessionIdOrEv, maybeEv) {
    var sid = '';
    var ev = sessionIdOrEv;
    if (typeof sessionIdOrEv === 'string') {
      sid = sessionIdOrEv;
      ev = maybeEv || {};
    }
    ev = (ev && typeof ev === 'object') ? ev : {};
    var payload = Object.assign({}, ev, {
      target: String(target || '').trim()
    });
    if (sid && !payload.session_id) {
      payload.session_id = sid;
    }
    return await request('POST', '/api/desktop/input', payload);
  }

  function desktopWSURL(target, sessionId) {
    var proto = (typeof location !== 'undefined' && location.protocol === 'https:') ? 'wss://' : 'ws://';
    var host = (typeof location !== 'undefined' && location.host) ? location.host : '127.0.0.1:10809';
    var qs = ['token=' + encodeURIComponent(getToken())];
    if (target) qs.push('target=' + encodeURIComponent(target));
    if (sessionId) qs.push('session_id=' + encodeURIComponent(sessionId));
    return proto + host + '/api/desktop/ws?' + qs.join('&');
  }

  async function desktopClipboard(target, op, text) {
    var payload = {
      target: String(target || '').trim(),
      op: String(op || 'get').trim() || 'get'
    };
    if (text !== undefined && text !== null) {
      payload.text = String(text);
    }
    var r = await request('POST', '/api/desktop/clipboard', payload);
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    return {
      ok: r && r.ok !== undefined ? Boolean(r.ok) : (inner.ok !== undefined ? Boolean(inner.ok) : true),
      text: inner.text !== undefined ? String(inner.text) : (r && r.text !== undefined ? String(r.text) : ''),
      via: (r && r.via) || '',
      raw: r
    };
  }

  async function desktopAction(target, action, confirm) {
    var r = await request('POST', '/api/desktop/action', {
      target: String(target || '').trim(),
      action: String(action || '').trim(),
      confirm: Boolean(confirm)
    });
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    return {
      ok: r && r.ok !== undefined ? Boolean(r.ok) : (inner.ok !== undefined ? Boolean(inner.ok) : true),
      message: inner.message || (r && r.message) || '',
      via: (r && r.via) || '',
      raw: r
    };
  }

  async function requestDesktopPermissions(openSettings) {
    return await request('POST', '/api/desktop/permissions/request', {
      open_settings: openSettings !== false
    });
  }

  async function listFiles(target, path) {
    var reqPath = path == null ? '' : String(path);
    var r = await request('POST', '/api/files/list', {
      target: String(target || '').trim(),
      path: reqPath
    });
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    return {
      path: inner.path !== undefined ? String(inner.path) : (r && r.path !== undefined ? String(r.path) : reqPath),
      entries: Array.isArray(inner.entries) ? inner.entries : (Array.isArray(r && r.entries) ? r.entries : []),
      via: (r && r.via) || '',
      raw: r
    };
  }

  async function readFile(target, path, maxBytes) {
    var payload = {
      target: String(target || '').trim(),
      path: String(path || '')
    };
    if (maxBytes !== undefined && maxBytes !== null && Number(maxBytes) > 0) {
      payload.max_bytes = Number(maxBytes);
    }
    var r = await request('POST', '/api/files/read', payload);
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    return {
      path: inner.path || (r && r.path) || payload.path,
      size: Number(inner.size !== undefined ? inner.size : (r && r.size) || 0),
      truncated: Boolean(inner.truncated !== undefined ? inner.truncated : (r && r.truncated)),
      content_base64: inner.content_base64 || inner.data_b64 || (r && (r.content_base64 || r.data_b64)) || '',
      via: (r && r.via) || '',
      raw: r
    };
  }

  async function writeFile(target, path, contentBase64, opts) {
    opts = opts || {};
    var payload = {
      target: String(target || '').trim(),
      path: String(path || ''),
      content_base64: String(contentBase64 || ''),
      create_dirs: opts.create_dirs !== undefined ? Boolean(opts.create_dirs) : true,
      append: Boolean(opts.append)
    };
    var r = await request('POST', '/api/files/write', payload);
    var inner = (r && r.result && typeof r.result === 'object') ? r.result : (r || {});
    var written = inner.bytes_written !== undefined
      ? Number(inner.bytes_written)
      : (inner.written !== undefined ? Number(inner.written) : Number((r && (r.bytes_written || r.written)) || 0));
    return {
      ok: r && r.ok !== undefined ? Boolean(r.ok) : true,
      path: inner.path || (r && r.path) || payload.path,
      bytes_written: written,
      written: written,
      via: (r && r.via) || '',
      raw: r
    };
  }

  async function uploadFileStream(target, path, file) {
    var fd = new FormData();
    fd.append('target', String(target || '').trim());
    fd.append('path', String(path || ''));
    fd.append('file', file, (file && file.name) || 'upload.bin');
    var headers = { Accept: 'application/json' };
    var tok = getToken();
    if (tok) headers['X-Aether-Token'] = tok;
    var resp = await fetch('/api/files/upload', {
      method: 'POST',
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: fd
    });
    var text = await resp.text();
    var data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { error: text || ('HTTP ' + resp.status) }; }
    if (!resp.ok || (data && data.error)) {
      throw new Error((data && data.error) || ('HTTP ' + resp.status));
    }
    return data;
  }

  async function downloadFileStream(target, path) {
    var headers = { 'Content-Type': 'application/json' };
    var tok = getToken();
    if (tok) headers['X-Aether-Token'] = tok;
    var resp = await fetch('/api/files/download', {
      method: 'POST',
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: JSON.stringify({ target: String(target || '').trim(), path: String(path || '') })
    });
    if (!resp.ok) {
      var errTxt = await resp.text();
      var errObj = {};
      try { errObj = errTxt ? JSON.parse(errTxt) : {}; } catch (_) {}
      throw new Error((errObj && errObj.error) || errTxt || ('HTTP ' + resp.status));
    }
    var blob = await resp.blob();
    return {
      blob: blob,
      size: Number(resp.headers.get('X-Aether-File-Size') || blob.size || 0),
      truncated: resp.headers.get('X-Aether-Truncated') === '1'
    };
  }

  async function fetchLocalUpdatePackage(targetOS, targetArch) {
    var qs = [];
    if (targetOS) qs.push('os=' + encodeURIComponent(String(targetOS)));
    if (targetArch) qs.push('arch=' + encodeURIComponent(String(targetArch)));
    var url = '/api/peer/update/local-package' + (qs.length ? ('?' + qs.join('&')) : '');
    return await request('GET', url);
  }

  async function startPeerUpdate(target, opts) {
    opts = opts || {};
    var targetOS = opts.target_os ? String(opts.target_os).trim() : '';
    var targetArch = opts.target_arch ? String(opts.target_arch).trim() : '';
    if (opts.file) {
      var fd = new FormData();
      fd.append('target', String(target || '').trim());
      if (targetOS) fd.append('target_os', targetOS);
      if (targetArch) fd.append('target_arch', targetArch);
      fd.append('file', opts.file, opts.file.name || 'package.bin');
      var headers = { Accept: 'application/json' };
      var tok = getToken();
      if (tok) headers['X-Aether-Token'] = tok;
      var resp = await fetch('/api/peer/update/start', {
        method: 'POST',
        headers: headers,
        credentials: 'same-origin',
        cache: 'no-store',
        body: fd
      });
      var text = await resp.text();
      var data = {};
      try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { error: text || ('HTTP ' + resp.status) }; }
      if (!resp.ok || (data && data.error)) {
        throw new Error((data && data.error) || ('HTTP ' + resp.status));
      }
      return data;
    }
    return await request('POST', '/api/peer/update/start', {
      target: String(target || '').trim(),
      target_os: targetOS,
      target_arch: targetArch,
      package_path: opts.package_path ? String(opts.package_path) : ''
    });
  }

  async function fetchPeerUpdateStatus(jobId) {
    var headers = { Accept: 'application/json' };
    var tok = getToken();
    if (tok) headers['X-Aether-Token'] = tok;
    var resp = await fetch('/api/peer/update/status?job_id=' + encodeURIComponent(String(jobId || '')), {
      method: 'GET',
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store'
    });
    var data = await resp.json();
    if (!resp.ok) {
      throw new Error((data && data.error) || ('HTTP ' + resp.status));
    }
    return data;
  }

  async function startPeerSpeedtest(target, opts) {
    opts = opts || {};
    return await request('POST', '/api/peer/speedtest/start', {
      target: String(target || '').trim(),
      streams: Number(opts.streams || 4),
      duration_sec: Number(opts.duration_sec || 5),
      max_mb_per_stream: Number(opts.max_mb_per_stream || 64),
      skip_upload: Boolean(opts.skip_upload)
    });
  }

  async function fetchPeerSpeedtestStatus(jobId) {
    var headers = { Accept: 'application/json' };
    var tok = getToken();
    if (tok) headers['X-Aether-Token'] = tok;
    var resp = await fetch('/api/peer/speedtest/status?job_id=' + encodeURIComponent(String(jobId || '')), {
      method: 'GET',
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store'
    });
    var data = await resp.json();
    if (!resp.ok) {
      throw new Error((data && data.error) || ('HTTP ' + resp.status));
    }
    return data;
  }

  async function cancelPeerSpeedtest(jobId) {
    if (!jobId) return;
    return await request('POST', '/api/peer/speedtest/cancel', { job_id: String(jobId) });
  }

  /* Native Bridges */
  async function nativeVpnToggle(enable, mode, exitPeer) {
    var ab = androidBridge();
    var ib = iosBridge();

    if (!enable) {
      if (ab && typeof ab.stopSystemVpn === 'function') {
        ab.stopSystemVpn();
      } else if (ib && typeof ib.postMessage === 'function') {
        ib.postMessage({ action: 'stopVpn' });
      }
      if (mode && typeof mode === 'object' && mode.skipConfigure) {
        return { ok: true, enabled: false };
      }
      if (getProfile() === 'mobile') {
        return await request('POST', '/api/vpn/configure', { enabled: false });
      }
      return { ok: true, enabled: false };
    }

    var cfg;
    if (mode && typeof mode === 'object' && mode.pipe_addr !== undefined) {
      cfg = mode;
    } else {
      var payload = { enabled: true };
      if (typeof mode === 'string' && mode) {
        payload.mode = mode;
      } else if (mode && typeof mode === 'object' && mode.mode) {
        payload.mode = mode.mode;
        if (mode.exit_peer) payload.exit_peer = mode.exit_peer;
      }
      if (exitPeer) {
        payload.exit_peer = String(exitPeer);
      }
      cfg = await request('POST', '/api/vpn/configure', payload);
    }

    if (ab && typeof ab.startSystemVpn === 'function') {
      ab.startSystemVpn(JSON.stringify(cfg));
    } else if (ib && typeof ib.postMessage === 'function') {
      ib.postMessage({ action: 'startVpn', config: cfg });
    }
    return cfg;
  }

  async function nativeRequestRoot() {
    var ab = androidBridge();
    if (!ab) return { ok: false, error: '当前环境不支持 Android Root 提权' };
    var fn = ab.requestRootAndEnableVisionTcp || ab.requestRoot;
    if (typeof fn !== 'function') {
      return { ok: false, error: '原生桥接缺少 Root 提权接口' };
    }
    await new Promise(function (resolve) { setTimeout(resolve, 30); });
    try {
      var raw = fn.call(ab);
      if (typeof raw === 'string') return JSON.parse(raw || '{}');
      return raw || { ok: false };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : String(err) };
    }
  }

  async function nativeDisableRoot() {
    var ab = androidBridge();
    if (!ab || typeof ab.disableRootMode !== 'function') {
      return { ok: false, error: '不支持切回普通模式' };
    }
    await new Promise(function (resolve) { setTimeout(resolve, 30); });
    try {
      var raw = ab.disableRootMode();
      if (typeof raw === 'string') return JSON.parse(raw || '{}');
      return raw || { ok: true };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : String(err) };
    }
  }

  function nativeRootStatus() {
    var ab = androidBridge();
    if (!ab || typeof ab.getRootInfoJson !== 'function') {
      return {
        su_present: false,
        prefer_root: false,
        running_as_root: false,
        visiontcp_supported: false
      };
    }
    try {
      var raw = ab.getRootInfoJson();
      return typeof raw === 'string' ? JSON.parse(raw || '{}') : (raw || {});
    } catch (_) {
      return {
        su_present: false,
        prefer_root: false,
        running_as_root: false,
        visiontcp_supported: false
      };
    }
  }

  async function nativeCopyText(text) {
    var str = text == null ? '' : String(text);
    if (!str) return false;

    var ab = androidBridge();
    if (ab && typeof ab.copyToClipboard === 'function') {
      ab.copyToClipboard(str);
      return true;
    }
    if (ab && typeof ab.copyText === 'function') {
      ab.copyText(str);
      return true;
    }
    var ib = iosBridge();
    if (ib && typeof ib.postMessage === 'function') {
      ib.postMessage({ action: 'copy', text: str });
      return true;
    }
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(str);
        return true;
      } catch (_) {}
    }
    if (typeof document !== 'undefined' && document.body) {
      var ta = document.createElement('textarea');
      ta.value = str;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try {
        ok = document.execCommand('copy');
      } catch (_) {}
      document.body.removeChild(ta);
      return ok;
    }
    return false;
  }

  function nativeShareText(text) {
    var str = text == null ? '' : String(text);
    if (!str) return false;
    var ab = androidBridge();
    if (ab && typeof ab.shareText === 'function') {
      ab.shareText(str);
      return true;
    }
    var ib = iosBridge();
    if (ib && typeof ib.postMessage === 'function') {
      ib.postMessage({ action: 'share', text: str });
      return true;
    }
    return nativeCopyText(str);
  }

  function nativeIsTermuxInstalled() {
    var ab = androidBridge();
    if (ab && typeof ab.isTermuxInstalled === 'function') {
      return Boolean(ab.isTermuxInstalled());
    }
    return false;
  }

  function nativeLaunchTermux() {
    var ab = androidBridge();
    if (ab && typeof ab.launchTermux === 'function') {
      return Boolean(ab.launchTermux());
    }
    return false;
  }

  function nativeWakeTermux() {
    var ab = androidBridge();
    if (ab && typeof ab.wakeTermuxSshd === 'function') {
      return ab.wakeTermuxSshd();
    }
    return 'unsupported';
  }

  var api = {
    getToken: getToken,
    setToken: setToken,
    getProfile: getProfile,
    request: request,
    fetchState: fetchState,
    previewMnemonic: previewMnemonic,
    createAccount: createAccount,
    importAccount: importAccount,
    fetchMnemonic: fetchMnemonic,
    updateProfile: updateProfile,
    logoutAccount: logoutAccount,
    connect: connect,
    disconnect: disconnect,
    updateAgent: updateAgent,
    toggleDesktopTun: toggleDesktopTun,
    installService: installService,
    upgradeService: upgradeService,
    uninstallService: uninstallService,
    replayDock: replayDock,
    configureVPN: configureVPN,
    probeVPN: probeVPN,
    configureBootstrap: configureBootstrap,
    addContact: addContact,
    removeContact: removeContact,
    fetchTermuxStatus: fetchTermuxStatus,
    configureTermux: configureTermux,
    sendChat: sendChat,
    execCommand: execCommand,
    fetchSysInfo: fetchSysInfo,
    startDesktop: startDesktop,
    stopDesktop: stopDesktop,
    sendDesktopInput: sendDesktopInput,
    desktopWSURL: desktopWSURL,
    desktopClipboard: desktopClipboard,
    desktopAction: desktopAction,
    requestDesktopPermissions: requestDesktopPermissions,
    listFiles: listFiles,
    readFile: readFile,
    writeFile: writeFile,
    uploadFileStream: uploadFileStream,
    downloadFileStream: downloadFileStream,
    fetchLocalUpdatePackage: fetchLocalUpdatePackage,
    startPeerUpdate: startPeerUpdate,
    fetchPeerUpdateStatus: fetchPeerUpdateStatus,
    startPeerSpeedtest: startPeerSpeedtest,
    fetchPeerSpeedtestStatus: fetchPeerSpeedtestStatus,
    cancelPeerSpeedtest: cancelPeerSpeedtest,
    isAndroidNative: isAndroidNative,
    isIOSNative: isIOSNative,
    nativeVpnToggle: nativeVpnToggle,
    nativeRequestRoot: nativeRequestRoot,
    nativeDisableRoot: nativeDisableRoot,
    nativeRootStatus: nativeRootStatus,
    nativeCopyText: nativeCopyText,
    nativeShareText: nativeShareText,
    nativeIsTermuxInstalled: nativeIsTermuxInstalled,
    nativeLaunchTermux: nativeLaunchTermux,
    nativeWakeTermux: nativeWakeTermux
  };

  global.AetherAPI = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
