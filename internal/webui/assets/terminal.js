(function (global) {
  'use strict';

  var CTRL_SEQ_MAP = {
    'ctrl+c': '\x03', 'ctrl-c': '\x03', 'c': '\x03', 'sigint': '\x03', 'int': '\x03',
    'ctrl+d': '\x04', 'ctrl-d': '\x04', 'd': '\x04', 'eof': '\x04',
    'ctrl+z': '\x1a', 'ctrl-z': '\x1a', 'z': '\x1a', 'sigtstp': '\x1a',
    'ctrl+l': '\x0c', 'ctrl-l': '\x0c', 'l': '\x0c', 'clear': '\x0c',
    'ctrl+a': '\x01', 'ctrl-a': '\x01', 'a': '\x01',
    'ctrl+e': '\x05', 'ctrl-e': '\x05', 'e': '\x05',
    'ctrl+k': '\x0b', 'ctrl-k': '\x0b', 'k': '\x0b',
    'ctrl+u': '\x15', 'ctrl-u': '\x15', 'u': '\x15',
    'ctrl+w': '\x17', 'ctrl-w': '\x17', 'w': '\x17',
    'ctrl+r': '\x12', 'ctrl-r': '\x12', 'r': '\x12',
    'esc': '\x1b', 'escape': '\x1b',
    'tab': '\t',
    'enter': '\r', 'return': '\r',
    'backspace': '\x7f',
    'up': '\x1b[A', 'arrowup': '\x1b[A',
    'down': '\x1b[B', 'arrowdown': '\x1b[B',
    'right': '\x1b[C', 'arrowright': '\x1b[C',
    'left': '\x1b[D', 'arrowleft': '\x1b[D',
    'home': '\x1b[H',
    'end': '\x1b[F',
    'pgup': '\x1b[5~', 'pageup': '\x1b[5~',
    'pgdn': '\x1b[6~', 'pagedown': '\x1b[6~'
  };

  var DARK_XTERM_THEME = {
    background: '#0c1017',
    foreground: '#e2e8f0',
    cursor: '#10b981',
    cursorAccent: '#0c1017',
    selectionBackground: 'rgba(56, 189, 248, 0.28)',
    black: '#1e293b',
    red: '#f87171',
    green: '#00f782',
    yellow: '#fbbf24',
    blue: '#60a5fa',
    magenta: '#c084fc',
    cyan: '#2dd4bf',
    white: '#e2e8f0',
    brightBlack: '#64748b',
    brightRed: '#fca5a5',
    brightGreen: '#4ade80',
    brightYellow: '#fde047',
    brightBlue: '#93c5fd',
    brightMagenta: '#d8b4fe',
    brightCyan: '#5eead4',
    brightWhite: '#ffffff'
  };

  var LIGHT_XTERM_THEME = {
    background: '#fbfcfe',
    foreground: '#1e293b',
    cursor: '#2563eb',
    cursorAccent: '#fbfcfe',
    selectionBackground: 'rgba(37, 99, 235, 0.2)',
    black: '#0f172a',
    red: '#dc2626',
    green: '#059669',
    yellow: '#d97706',
    blue: '#2563eb',
    magenta: '#9333ea',
    cyan: '#0891b2',
    white: '#e2e8f0',
    brightBlack: '#64748b',
    brightRed: '#ef4444',
    brightGreen: '#10b981',
    brightYellow: '#f59e0b',
    brightBlue: '#3b82f6',
    brightMagenta: '#a855f7',
    brightCyan: '#06b6d4',
    brightWhite: '#f8fafc'
  };

  function encodeUtf8Base64(str) {
    var bytes;
    if (typeof TextEncoder !== 'undefined') {
      bytes = new TextEncoder().encode(String(str || ''));
    } else {
      var raw = unescape(encodeURIComponent(String(str || '')));
      bytes = new Uint8Array(raw.length);
      for (var i = 0; i < raw.length; i++) {
        bytes[i] = raw.charCodeAt(i);
      }
    }
    var chunks = [];
    for (var off = 0; off < bytes.length; off += 0x8000) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(off, off + 0x8000)));
    }
    return btoa(chunks.join(''));
  }

  function decodeBase64Bytes(b64) {
    if (!b64) return new Uint8Array(0);
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function getAuthToken() {
    if (global.AetherAPI && typeof global.AetherAPI.getToken === 'function') {
      return global.AetherAPI.getToken();
    }
    try {
      if (typeof document !== 'undefined' && document.cookie) {
        var m = document.cookie.match(/(?:^|;\s*)(?:aether_token|aether_mobile_token)=([^;]+)/);
        if (m) return decodeURIComponent(m[1]);
      }
    } catch (_) {}
    return '';
  }

  async function apiRequest(method, path, body) {
    if (global.AetherAPI && typeof global.AetherAPI.request === 'function') {
      return await global.AetherAPI.request(method, path, body);
    }
    var m = String(method || 'GET').toUpperCase();
    var headers = { Accept: 'application/json' };
    var tok = getAuthToken();
    if (tok) headers['X-Aether-Token'] = tok;
    var opts = { method: m, headers: headers, credentials: 'same-origin', cache: 'no-store' };
    if (m !== 'GET' && m !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body === undefined ? {} : body);
    }
    var res = await fetch(path, opts);
    var data = await res.json();
    if (!res.ok || (data && data.error)) {
      var err = new Error((data && data.error) || ('HTTP ' + res.status));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function normalizeSession(raw) {
    raw = raw && typeof raw === 'object' ? raw : {};
    var id = raw.id || raw.session_id || '';
    var sid = raw.session_id || raw.id || '';
    return {
      id: id,
      session_id: sid,
      pty_id: raw.pty_id || '',
      target: raw.target || '',
      shell: raw.shell || 'auto',
      cwd: raw.cwd || '',
      alive: raw.alive !== undefined ? Boolean(raw.alive) : true,
      exit_code: Number(raw.exit_code || 0),
      exit_err: raw.exit_err || '',
      created_at: Number(raw.created_at || 0)
    };
  }

  function resolveCtrlSeq(name) {
    if (name == null) return '';
    var raw = String(name);
    var key = raw.trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(CTRL_SEQ_MAP, key)) {
      return CTRL_SEQ_MAP[key];
    }
    var m = key.match(/^ctrl[+-]([a-z])$/);
    if (m) {
      return String.fromCharCode(m[1].charCodeAt(0) - 96);
    }
    if (key.length === 1 && key >= 'a' && key <= 'z') {
      return String.fromCharCode(key.charCodeAt(0) - 96);
    }
    return raw;
  }

  function create(containerEl, options) {
    if (!containerEl) {
      throw new Error('AetherTerminal.create requires a container element');
    }
    var opts = options || {};
    var onStatus = typeof opts.onStatus === 'function' ? opts.onStatus : null;
    var onSessions = typeof opts.onSessions === 'function' ? opts.onSessions : null;
    var onTouchLongPress = typeof opts.onTouchLongPress === 'function' ? opts.onTouchLongPress : null;
    var onCopy = typeof opts.onCopy === 'function' ? opts.onCopy : null;
    var onSelectionChange = typeof opts.onSelectionChange === 'function' ? opts.onSelectionChange : null;

    var profile = opts.profile || (global.AetherAPI ? global.AetherAPI.getProfile() : 'desktop');
    var caps = opts.caps || null;

    var term = null;
    var fitAddon = null;
    var ws = null;
    var pollTimer = null;
    var pollInFlight = false;
    var destroyed = false;
    var resizeObserver = null;
    var syncInFlight = false;
    var touchLongPressTimer = null;
    var touchStartPos = null;
    var suppressFocusUntil = 0;
    var fitRafId = 0;
    var resizeSendTimer = null;

    var activeTargetVal = '';
    var activeIdVal = '';
    var desktopSessions = [];
    var pollSessions = new Map();
    var lastSentCols = 0;
    var lastSentRows = 0;

    var pendingPollInput = '';
    var pollInputChain = Promise.resolve();

    function getMode() {
      if (caps && typeof caps === 'object') {
        if (caps.terminal_ws) return 'ws';
        if (caps.terminal_poll) return 'poll';
      }
      if (profile === 'mobile') return 'poll';
      return 'ws';
    }

    function emitStatus(payload) {
      if (destroyed || !onStatus) return;
      try {
        onStatus(payload);
      } catch (_) {}
    }

    function emitSessionsList(list) {
      if (destroyed || !onSessions) return;
      try {
        onSessions(list.slice());
      } catch (_) {}
    }

    function currentSessionsArray() {
      if (getMode() === 'ws') {
        return desktopSessions.map(normalizeSession);
      }
      var arr = [];
      pollSessions.forEach(function (entry) {
        arr.push(normalizeSession(entry.info));
      });
      return arr;
    }

    function resolveThemeObj(themeOpt) {
      if (themeOpt && typeof themeOpt === 'object') return themeOpt;
      if (themeOpt === 'light') return LIGHT_XTERM_THEME;
      if (themeOpt === 'dark') return DARK_XTERM_THEME;
      try {
        if (typeof document !== 'undefined' && document.documentElement && document.documentElement.dataset) {
          return document.documentElement.dataset.theme === 'light' ? LIGHT_XTERM_THEME : DARK_XTERM_THEME;
        }
      } catch (_) {}
      return DARK_XTERM_THEME;
    }

    function setTheme(themeOpt) {
      opts.theme = themeOpt;
      var tObj = resolveThemeObj(themeOpt);
      if (term) {
        try {
          if (term.options) {
            term.options.theme = tObj;
          } else if (typeof term.setOption === 'function') {
            term.setOption('theme', tObj);
          }
        } catch (_) {}
      }
      if (containerEl && containerEl.style) {
        containerEl.style.backgroundColor = tObj.background;
      }
    }

    function ensureXTerm() {
      if (destroyed || term) return Boolean(term);
      var TermCtor = global.Terminal;
      if (typeof TermCtor !== 'function') return false;

      var narrow = containerEl.clientWidth > 0 && containerEl.clientWidth < 540;
      var termTheme = resolveThemeObj(opts.theme);
      if (containerEl && containerEl.style) {
        containerEl.style.backgroundColor = termTheme.background;
      }

      term = new TermCtor({
        cursorBlink: true,
        cursorStyle: 'bar',
        scrollback: 5000,
        fontSize: narrow ? 12.5 : 13.5,
        lineHeight: 1.32,
        fontFamily: '"SF Mono", "JetBrains Mono", "Roboto Mono", Menlo, Consolas, monospace',
        theme: termTheme
      });

      var FitCtor = global.FitAddon && global.FitAddon.FitAddon;
      if (typeof FitCtor === 'function') {
        fitAddon = new FitCtor();
        term.loadAddon(fitAddon);
      }

      containerEl.textContent = '';
      term.open(containerEl);

      term.onData(function (data) {
        sendText(data);
      });

      term.onResize(function (sz) {
        if (!sz || !sz.cols || !sz.rows) return;
        sendResize(sz.cols, sz.rows);
      });

      if (typeof term.onSelectionChange === 'function' && onSelectionChange) {
        term.onSelectionChange(function () {
          try {
            onSelectionChange(term ? term.getSelection() : '');
          } catch (_) {}
        });
      }

      if (typeof term.attachCustomKeyEventHandler === 'function') {
        term.attachCustomKeyEventHandler(function (ev) {
          if (!ev || ev.type !== 'keydown') return true;
          var key = String(ev.key || '').toLowerCase();
          if ((ev.metaKey || ev.ctrlKey) && !ev.altKey && key === 'c') {
            if (term && typeof term.hasSelection === 'function' && term.hasSelection()) {
              var sel = term.getSelection();
              if (sel) {
                if (onCopy) {
                  try { onCopy(sel); } catch (_) {}
                } else if (global.AetherAPI && typeof global.AetherAPI.nativeCopyText === 'function') {
                  global.AetherAPI.nativeCopyText(sel);
                } else if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
                  navigator.clipboard.writeText(sel).catch(function () {});
                }
                return false;
              }
            }
          }
          return true;
        });
      }

      return true;
    }

    function cancelTouchLongPress() {
      if (touchLongPressTimer) {
        clearTimeout(touchLongPressTimer);
        touchLongPressTimer = null;
      }
      touchStartPos = null;
    }

    function onContainerTouchStart(ev) {
      if (destroyed || !onTouchLongPress || !term) return;
      if (!ev || !ev.touches || ev.touches.length !== 1) {
        cancelTouchLongPress();
        return;
      }
      var t = ev.touches[0];
      touchStartPos = { x: t.clientX, y: t.clientY };
      if (touchLongPressTimer) clearTimeout(touchLongPressTimer);
      touchLongPressTimer = setTimeout(function () {
        touchLongPressTimer = null;
        if (destroyed || !touchStartPos || !term) return;
        var pos = { clientX: touchStartPos.x, clientY: touchStartPos.y };
        touchStartPos = null;
        suppressFocusUntil = Date.now() + 500;
        if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
          try { navigator.vibrate(18); } catch (_) {}
        }
        try {
          onTouchLongPress(pos);
        } catch (_) {}
      }, 420);
    }

    function onContainerTouchMove(ev) {
      if (!touchLongPressTimer || !touchStartPos) return;
      if (!ev || !ev.touches || ev.touches.length !== 1) {
        cancelTouchLongPress();
        return;
      }
      var t = ev.touches[0];
      var dx = t.clientX - touchStartPos.x;
      var dy = t.clientY - touchStartPos.y;
      if (dx * dx + dy * dy > 100) {
        cancelTouchLongPress();
      }
    }

    function onContainerTouchEnd() {
      cancelTouchLongPress();
    }

    if (typeof containerEl.addEventListener === 'function') {
      containerEl.addEventListener('touchstart', onContainerTouchStart, { passive: true });
      containerEl.addEventListener('touchmove', onContainerTouchMove, { passive: true });
      containerEl.addEventListener('touchend', onContainerTouchEnd, { passive: true });
      containerEl.addEventListener('touchcancel', onContainerTouchEnd, { passive: true });
    }

    function flushResizeNow(cols, rows) {
      if (!activeIdVal || cols <= 0 || rows <= 0) return;
      if (cols === lastSentCols && rows === lastSentRows) return;
      lastSentCols = cols;
      lastSentRows = rows;

      if (getMode() === 'ws') {
        if (ws && ws.readyState === 1) {
          try {
            ws.send(JSON.stringify({ type: 'resize', cols: cols, rows: rows }));
          } catch (_) {}
        }
        return;
      }

      var sess = pollSessions.get(activeIdVal);
      if (sess && sess.info.alive) {
        apiRequest('POST', '/api/pty/resize', {
          session_id: activeIdVal,
          cols: cols,
          rows: rows
        }).catch(function () {});
      }
    }

    function isHostLiveResizing() {
      try {
        return Boolean(typeof document !== 'undefined' && document.documentElement && document.documentElement.dataset && document.documentElement.dataset.resizing === '1');
      } catch (_) {
        return false;
      }
    }

    function sendResize(cols, rows) {
      if (!activeIdVal || cols <= 0 || rows <= 0) return;
      if (cols === lastSentCols && rows === lastSentRows) return;
      if (!isHostLiveResizing()) {
        if (resizeSendTimer) {
          clearTimeout(resizeSendTimer);
          resizeSendTimer = null;
        }
        flushResizeNow(cols, rows);
        return;
      }
      if (resizeSendTimer) clearTimeout(resizeSendTimer);
      resizeSendTimer = setTimeout(function () {
        resizeSendTimer = null;
        if (!destroyed && term && term.cols && term.rows) {
          flushResizeNow(term.cols, term.rows);
        }
      }, 75);
    }

    function fit() {
      if (destroyed) return;
      if (containerEl.offsetParent === null && containerEl.clientWidth === 0) return;
      if (!ensureXTerm() || !fitAddon) return;
      var rect = containerEl.getBoundingClientRect ? containerEl.getBoundingClientRect() : null;
      var w = rect ? rect.width : containerEl.clientWidth;
      var h = rect ? rect.height : containerEl.clientHeight;
      if (w < 24 || h < 24) return;
      try {
        fitAddon.fit();
        if (term && term.cols && term.rows) {
          sendResize(term.cols, term.rows);
        }
      } catch (_) {}
    }

    function scheduleFit() {
      if (destroyed || fitRafId) return;
      if (typeof global.requestAnimationFrame === 'function') {
        fitRafId = global.requestAnimationFrame(function () {
          fitRafId = 0;
          fit();
        });
      } else {
        fit();
      }
    }

    function detachWS() {
      if (ws) {
        var old = ws;
        ws = null;
        old.onopen = null;
        old.onmessage = null;
        old.onerror = null;
        old.onclose = null;
        try { old.close(); } catch (_) {}
      }
    }

    function stopPolling() {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      pollInFlight = false;
    }

    function flushPollInput(sessionId) {
      if (!pendingPollInput || destroyed) return Promise.resolve();
      var chunk = pendingPollInput;
      pendingPollInput = '';
      return apiRequest('POST', '/api/pty/input', {
        session_id: sessionId,
        data_b64: encodeUtf8Base64(chunk)
      }).then(function () {
        setTimeout(function () {
          if (!destroyed && activeIdVal === sessionId) {
            pollOnce(sessionId);
          }
        }, 40);
      });
    }

    function sendText(str) {
      if (destroyed || str == null || str === '') return false;
      var text = String(str);
      if (!activeIdVal) return false;

      if (getMode() === 'ws') {
        if (ws && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: 'input', data: text }));
          return true;
        }
        return false;
      }

      var sess = pollSessions.get(activeIdVal);
      if (!sess || !sess.info.alive) return false;
      var sid = activeIdVal;
      pendingPollInput += text;
      pollInputChain = pollInputChain.then(function () {
        return flushPollInput(sid);
      }).catch(function (err) {
        emitStatus({
          connected: false,
          alive: false,
          state: 'error',
          target: activeTargetVal,
          ptyId: sid,
          mode: 'poll',
          message: err ? err.message : '输入发送失败'
        });
      });
      return true;
    }

    function sendCtrl(name) {
      var seq = resolveCtrlSeq(name);
      if (!seq) return false;
      return sendText(seq);
    }

    function appendPollBytes(sess, bytes) {
      if (!bytes || bytes.length === 0) return;
      sess.chunks.push(bytes);
      sess.cachedBytes += bytes.length;
      while (sess.cachedBytes > 256 * 1024 && sess.chunks.length > 1) {
        var dropped = sess.chunks.shift();
        sess.cachedBytes -= dropped.length;
      }
      if (term && activeIdVal === sess.info.session_id) {
        term.write(bytes);
      }
    }

    async function pollOnce(sessionId) {
      if (destroyed || pollInFlight || activeIdVal !== sessionId || getMode() !== 'poll') return;
      var sess = pollSessions.get(sessionId);
      if (!sess || !sess.info.alive) {
        stopPolling();
        return;
      }
      pollInFlight = true;
      try {
        var r = await apiRequest('POST', '/api/pty/poll', {
          session_id: sessionId,
          offset: sess.offset
        });
        if (destroyed || activeIdVal !== sessionId) return;
        if (r.data_b64) {
          appendPollBytes(sess, decodeBase64Bytes(r.data_b64));
        }
        if (typeof r.next_offset === 'number') {
          sess.offset = r.next_offset;
        }
        if (r.shell) sess.info.shell = r.shell;
        if (r.cwd) sess.info.cwd = r.cwd;
        if (r.alive === false) {
          sess.info.alive = false;
          sess.info.exit_code = Number(r.exit_code || 0);
          sess.info.exit_err = r.exit_err || '';
          stopPolling();
          if (term) {
            term.write('\r\n\x1b[90m[进程已退出 exit=' + sess.info.exit_code + (sess.info.exit_err ? (' ' + sess.info.exit_err) : '') + ']\x1b[0m\r\n');
          }
          emitSessionsList(currentSessionsArray());
          emitStatus({
            connected: false,
            alive: false,
            state: 'exited',
            target: sess.info.target,
            ptyId: sessionId,
            shell: sess.info.shell,
            cwd: sess.info.cwd,
            exitCode: sess.info.exit_code,
            exitErr: sess.info.exit_err,
            mode: 'poll',
            message: '会话已退出 (code=' + sess.info.exit_code + ')'
          });
        }
      } catch (err) {
        if (err && (err.status === 404 || err.status === 400)) {
          sess.info.alive = false;
          stopPolling();
          emitSessionsList(currentSessionsArray());
          emitStatus({
            connected: false,
            alive: false,
            state: 'closed',
            target: sess.info.target,
            ptyId: sessionId,
            mode: 'poll',
            message: err.message
          });
        }
      } finally {
        pollInFlight = false;
      }
    }

    function startPolling(sessionId) {
      stopPolling();
      pollTimer = setInterval(function () {
        pollOnce(sessionId);
      }, 140);
      setTimeout(function () {
        pollOnce(sessionId);
      }, 45);
    }

    async function listSessions(target) {
      if (destroyed) return [];
      if (getMode() === 'poll') {
        var list = currentSessionsArray();
        emitSessionsList(list);
        return list;
      }

      var cols = (term && term.cols) ? term.cols : 100;
      var rows = (term && term.rows) ? term.rows : 30;
      try {
        if (target && !syncInFlight) {
          syncInFlight = true;
          try {
            var sr = await apiRequest('POST', '/api/pty/sync', {
              target: String(target),
              cols: cols,
              rows: rows
            });
            desktopSessions = Array.isArray(sr.tabs) ? sr.tabs.map(normalizeSession) : [];
          } catch (syncErr) {
            if (syncErr && syncErr.data && Array.isArray(syncErr.data.tabs)) {
              desktopSessions = syncErr.data.tabs.map(normalizeSession);
            } else {
              var lrFallback = await apiRequest('GET', '/api/pty/list');
              desktopSessions = Array.isArray(lrFallback.tabs) ? lrFallback.tabs.map(normalizeSession) : [];
            }
          } finally {
            syncInFlight = false;
          }
        } else {
          var lr = await apiRequest('GET', '/api/pty/list');
          desktopSessions = Array.isArray(lr.tabs) ? lr.tabs.map(normalizeSession) : [];
        }
      } catch (_) {}

      var out = currentSessionsArray();
      emitSessionsList(out);
      return out;
    }

    async function attach(target, ptyId) {
      if (destroyed) return null;
      ensureXTerm();

      if (getMode() === 'poll') {
        stopPolling();
        detachWS();
        var targetId = String(ptyId || '');
        var found = pollSessions.get(targetId) || null;
        if (!found) {
          pollSessions.forEach(function (entry) {
            if (!found && (entry.info.pty_id === targetId || entry.info.id === targetId)) {
              found = entry;
            }
          });
        }
        if (!found) {
          throw new Error('未找到对应的终端会话');
        }
        activeIdVal = found.info.session_id;
        activeTargetVal = found.info.target || target || '';
        lastSentCols = 0;
        lastSentRows = 0;
        if (term) {
          term.reset();
          for (var i = 0; i < found.chunks.length; i++) {
            term.write(found.chunks[i]);
          }
          term.focus();
        }
        fit();
        if (found.info.alive) {
          startPolling(activeIdVal);
        }
        emitStatus({
          connected: found.info.alive,
          alive: found.info.alive,
          state: found.info.alive ? 'connected' : 'exited',
          target: activeTargetVal,
          ptyId: activeIdVal,
          shell: found.info.shell,
          cwd: found.info.cwd,
          exitCode: found.info.exit_code,
          mode: 'poll',
          message: found.info.alive ? '终端已连接' : '会话已结束'
        });
        return normalizeSession(found.info);
      }

      // Desktop WebSocket mode
      stopPolling();
      detachWS();

      var match = desktopSessions.find(function (s) {
        return s.id === ptyId || s.pty_id === ptyId;
      }) || null;
      var tabId = match ? match.id : String(ptyId || '');
      if (!tabId) throw new Error('无效的终端会话 ID');

      activeIdVal = tabId;
      activeTargetVal = (match && match.target) || target || '';
      lastSentCols = 0;
      lastSentRows = 0;
      if (term) {
        term.reset();
      }

      var proto = (typeof location !== 'undefined' && location.protocol === 'https:') ? 'wss://' : 'ws://';
      var host = (typeof location !== 'undefined' && location.host) ? location.host : '127.0.0.1:10809';
      var tok = getAuthToken();
      var wsUrl = proto + host + '/api/pty/ws?id=' + encodeURIComponent(tabId) + '&token=' + encodeURIComponent(tok);

      var sock = new WebSocket(wsUrl);
      sock.binaryType = 'arraybuffer';
      ws = sock;

      emitStatus({
        connected: false,
        alive: match ? match.alive : true,
        state: 'connecting',
        target: activeTargetVal,
        ptyId: tabId,
        shell: match ? match.shell : '',
        cwd: match ? match.cwd : '',
        mode: 'ws',
        message: '正在连接终端 WebSocket...'
      });

      sock.onopen = function () {
        if (destroyed || ws !== sock) return;
        fit();
        if (term) term.focus();
        emitStatus({
          connected: true,
          alive: match ? match.alive : true,
          state: 'connected',
          target: activeTargetVal,
          ptyId: tabId,
          shell: match ? match.shell : '',
          cwd: match ? match.cwd : '',
          mode: 'ws',
          message: '终端已连接'
        });
      };

      sock.onmessage = function (ev) {
        if (destroyed || ws !== sock || !term) return;
        if (ev.data instanceof ArrayBuffer) {
          term.write(new Uint8Array(ev.data));
        } else {
          term.write(ev.data);
        }
      };

      sock.onclose = function () {
        if (destroyed || ws !== sock) return;
        ws = null;
        emitStatus({
          connected: false,
          alive: false,
          state: 'closed',
          target: activeTargetVal,
          ptyId: tabId,
          shell: match ? match.shell : '',
          cwd: match ? match.cwd : '',
          mode: 'ws',
          message: '终端连接已断开'
        });
      };

      sock.onerror = function () {
        if (destroyed || ws !== sock) return;
        emitStatus({
          connected: false,
          alive: false,
          state: 'error',
          target: activeTargetVal,
          ptyId: tabId,
          mode: 'ws',
          message: 'WebSocket 终端连接异常'
        });
      };

      return match ? normalizeSession(match) : normalizeSession({ id: tabId, target: activeTargetVal });
    }

    async function open(target, openOpts) {
      if (destroyed) return null;
      openOpts = openOpts || {};
      ensureXTerm();
      fit();

      var t = String(target || '').trim();
      var shell = String(openOpts.shell || 'auto');
      var mode = getMode();
      var cols = Number(openOpts.cols || (term && term.cols) || (mode === 'poll' ? 80 : 100));
      var rows = Number(openOpts.rows || (term && term.rows) || (mode === 'poll' ? 24 : 30));

      emitStatus({
        connected: false,
        alive: false,
        state: 'opening',
        target: t,
        ptyId: '',
        mode: mode,
        message: '正在打开交互式终端...'
      });

      if (mode === 'ws') {
        var r = await apiRequest('POST', '/api/pty/open', {
          target: t,
          shell: shell,
          cols: cols,
          rows: rows
        });
        var tab = normalizeSession(r.tab || r);
        await listSessions();
        await attach(tab.target || t, tab.id);
        return tab;
      }

      stopPolling();
      detachWS();

      var mr = await apiRequest('POST', '/api/pty/open', {
        target: t || 'local',
        shell: shell,
        cols: cols,
        rows: rows
      });

      var norm = normalizeSession({
        id: mr.session_id || mr.id,
        session_id: mr.session_id || mr.id,
        pty_id: mr.pty_id,
        target: mr.target || t || 'local',
        shell: mr.shell || shell,
        cwd: mr.cwd || '',
        alive: mr.alive !== undefined ? mr.alive : true,
        exit_code: mr.exit_code || 0,
        exit_err: mr.exit_err || ''
      });

      var sess = {
        info: norm,
        offset: Number(mr.next_offset || 0),
        chunks: [],
        cachedBytes: 0
      };
      pollSessions.set(norm.session_id, sess);
      activeIdVal = norm.session_id;
      activeTargetVal = norm.target;
      lastSentCols = 0;
      lastSentRows = 0;

      if (term) {
        term.reset();
      }
      var initB64 = mr.scrollback_b64 || mr.data_b64 || '';
      if (initB64) {
        appendPollBytes(sess, decodeBase64Bytes(initB64));
      }
      if (term) {
        term.focus();
      }
      fit();
      emitSessionsList(currentSessionsArray());

      if (norm.alive) {
        startPolling(norm.session_id);
      }

      emitStatus({
        connected: norm.alive,
        alive: norm.alive,
        state: norm.alive ? 'connected' : 'exited',
        target: norm.target,
        ptyId: norm.session_id,
        shell: norm.shell,
        cwd: norm.cwd,
        exitCode: norm.exit_code,
        mode: 'poll',
        message: norm.alive ? '终端已连接' : '会话已退出'
      });
      return norm;
    }

    async function close(ptyId) {
      var targetId = String(ptyId || activeIdVal || '');
      var mode = getMode();

      if (!targetId) {
        stopPolling();
        detachWS();
        return;
      }

      if (targetId === activeIdVal) {
        stopPolling();
        detachWS();
        activeIdVal = '';
        activeTargetVal = '';
        lastSentCols = 0;
        lastSentRows = 0;
        if (term) term.reset();
        emitStatus({
          connected: false,
          alive: false,
          state: 'closed',
          target: '',
          ptyId: '',
          mode: mode,
          message: '终端已关闭'
        });
      }

      if (mode === 'ws') {
        await apiRequest('POST', '/api/pty/close', { id: targetId }).catch(function () {});
        await listSessions();
        return;
      }

      pollSessions.delete(targetId);
      await apiRequest('POST', '/api/pty/close', { session_id: targetId }).catch(function () {});
      emitSessionsList(currentSessionsArray());
    }

    function setProfile(nextProfile, nextCaps) {
      if (nextProfile) profile = String(nextProfile);
      if (nextCaps && typeof nextCaps === 'object') caps = nextCaps;
    }

    function isOpen() {
      if (!activeIdVal) return false;
      if (getMode() === 'ws') {
        return Boolean(ws && (ws.readyState === 1 || ws.readyState === 0));
      }
      var sess = pollSessions.get(activeIdVal);
      return Boolean(sess && sess.info.alive);
    }

    function activeTarget() {
      return activeTargetVal;
    }

    function activePtyId() {
      return activeIdVal;
    }

    function clear() {
      if (term) term.clear();
    }

    function onWindowResize() {
      scheduleFit();
    }

    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', onWindowResize, { passive: true });
    }
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(function () {
        if (!destroyed) scheduleFit();
      });
      resizeObserver.observe(containerEl);
    }

    function destroy() {
      if (destroyed) return;
      destroyed = true;
      if (fitRafId && typeof global.cancelAnimationFrame === 'function') {
        global.cancelAnimationFrame(fitRafId);
        fitRafId = 0;
      }
      if (resizeSendTimer) {
        clearTimeout(resizeSendTimer);
        resizeSendTimer = null;
      }
      cancelTouchLongPress();
      stopPolling();
      detachWS();
      if (typeof containerEl.removeEventListener === 'function') {
        containerEl.removeEventListener('touchstart', onContainerTouchStart);
        containerEl.removeEventListener('touchmove', onContainerTouchMove);
        containerEl.removeEventListener('touchend', onContainerTouchEnd);
        containerEl.removeEventListener('touchcancel', onContainerTouchEnd);
      }
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      if (typeof global.removeEventListener === 'function') {
        global.removeEventListener('resize', onWindowResize);
      }
      if (term) {
        try { term.dispose(); } catch (_) {}
        term = null;
      }
      fitAddon = null;
      pollSessions.clear();
      desktopSessions = [];
      activeIdVal = '';
      activeTargetVal = '';
    }

    ensureXTerm();

    function focus() {
      if (Date.now() < suppressFocusUntil) return;
      if (term && typeof term.focus === 'function') {
        try { term.focus(); } catch (_) {}
      }
    }

    function blur() {
      if (term && typeof term.blur === 'function') {
        try { term.blur(); } catch (_) {}
      }
      try {
        var helper = containerEl && containerEl.querySelector ? containerEl.querySelector('.xterm-helper-textarea') : null;
        if (helper && typeof helper.blur === 'function') helper.blur();
      } catch (_) {}
    }

    function hasSelection() {
      return Boolean(term && typeof term.hasSelection === 'function' && term.hasSelection());
    }

    function getSelection() {
      if (!term || typeof term.getSelection !== 'function') return '';
      try { return term.getSelection() || ''; } catch (_) { return ''; }
    }

    function clearSelection() {
      if (term && typeof term.clearSelection === 'function') {
        try { term.clearSelection(); } catch (_) {}
      }
    }

    function selectAll() {
      if (term && typeof term.selectAll === 'function') {
        try { term.selectAll(); } catch (_) {}
      }
    }

    function getBufferSnapshot() {
      var empty = {
        fullText: '',
        viewportText: '',
        viewportStartLine: 0,
        viewportEndLine: 0,
        totalLines: 0,
        rows: (term && term.rows) || 24,
        atBottom: true
      };
      if (!term || !term.buffer || !term.buffer.active) return empty;
      var buf = term.buffer.active;
      var totalRaw = Number(buf.length || 0);
      var rows = Number(term.rows || 24);
      var viewportY = Number(buf.viewportY || 0);
      var baseY = Number(buf.baseY || 0);
      var viewportEndRaw = Math.min(totalRaw - 1, viewportY + rows - 1);

      var logicalLines = [];
      var viewportStartLine = 0;
      var viewportEndLine = 0;
      var seenViewportStart = false;

      for (var i = 0; i < totalRaw; i++) {
        var line = buf.getLine(i);
        if (!line) continue;
        var nextLine = (i + 1 < totalRaw) ? buf.getLine(i + 1) : null;
        var nextIsWrapped = Boolean(nextLine && nextLine.isWrapped);
        var text = line.translateToString(!nextIsWrapped);

        if (line.isWrapped && logicalLines.length > 0) {
          logicalLines[logicalLines.length - 1] += text;
        } else {
          logicalLines.push(text);
        }

        var logicalIdx = logicalLines.length - 1;
        if (!seenViewportStart && i >= viewportY) {
          viewportStartLine = logicalIdx;
          seenViewportStart = true;
        }
        if (i <= viewportEndRaw) {
          viewportEndLine = logicalIdx;
        }
      }

      while (logicalLines.length > 0 && logicalLines[logicalLines.length - 1] === '') {
        logicalLines.pop();
      }
      if (logicalLines.length === 0) return empty;

      viewportStartLine = Math.min(viewportStartLine, logicalLines.length - 1);
      viewportEndLine = Math.min(Math.max(viewportEndLine, viewportStartLine), logicalLines.length - 1);

      var vpSlice = logicalLines.slice(viewportStartLine, viewportEndLine + 1);
      while (vpSlice.length > 0 && vpSlice[vpSlice.length - 1] === '') {
        vpSlice.pop();
      }

      return {
        fullText: logicalLines.join('\n'),
        viewportText: vpSlice.join('\n'),
        viewportStartLine: viewportStartLine,
        viewportEndLine: viewportEndLine,
        totalLines: logicalLines.length,
        rows: rows,
        atBottom: viewportY >= Math.max(0, baseY - 1)
      };
    }

    return {
      setProfile: setProfile,
      setTheme: setTheme,
      listSessions: listSessions,
      open: open,
      attach: attach,
      close: close,
      fit: fit,
      focus: focus,
      blur: blur,
      clear: clear,
      sendText: sendText,
      sendCtrl: sendCtrl,
      hasSelection: hasSelection,
      getSelection: getSelection,
      clearSelection: clearSelection,
      selectAll: selectAll,
      getBufferSnapshot: getBufferSnapshot,
      isOpen: isOpen,
      activeTarget: activeTarget,
      activePtyId: activePtyId,
      destroy: destroy
    };
  }

  var mod = {
    create: create
  };

  global.AetherTerminal = mod;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = mod;
  }
})(typeof window !== 'undefined' ? window : globalThis);
