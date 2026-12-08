(function (global) {
  'use strict';

  var STORAGE_KEYS = {
    quality: 'aether_uu_quality',
    fps: 'aether_uu_fps',
    maxWidth: 'aether_uu_max_width',
    scaleMode: 'aether_uu_scale_mode',
    controlMode: 'aether_uu_control_mode',
    naturalScroll: 'aether_uu_natural_scroll',
    macShortcuts: 'aether_uu_mac_shortcuts',
    showCursor: 'aether_uu_show_cursor',
    hudVisible: 'aether_uu_hud_visible',
    ballPos: 'aether_uu_ball_pos'
  };

  var I18N = {
    zh: {
      connecting: '正在建立加密桌面画面...',
      cancel: '取消',
      viewOnlyTag: '只看模式',
      controlTag: '操控中',
      annotatingTag: '批注画笔中',
      clearAnnot: '清除批注',
      exitAnnot: '退出画笔',
      resetZoom: '重置缩放',
      keys: '键盘',
      files: '文件',
      fullscreen: '全屏',
      exitFullscreen: '退出全屏',
      disconnect: '断开',
      leftBtn: '左键',
      dragBtn: '拖拽',
      rightBtn: '右键',
      ctrlTitle: '控制中心',
      qualityLabel: '画质档位',
      qAuto: '自动 (72)',
      qRaw: '原画 (90)',
      qUltra: '超清 (78)',
      qHd: '高清 (60)',
      qSmooth: '流畅 (42)',
      fpsLabel: '帧率上限',
      resLabel: '分辨率上限',
      resOrig: '原始 (2560)',
      viewportLabel: '视口适配',
      scaleFit: '适应屏幕',
      scaleActual: '1:1 原比例',
      scaleFill: '铺满屏幕',
      modeLabel: '会话模式',
      modeControl: '操控模式',
      modeViewOnly: '只看模式',
      modeAnnotate: '批注画笔',
      touchLabel: '触控操作方式',
      touchTrackpad: '触控板虚拟光标',
      touchDirect: '触控直点',
      periphLabel: '外设与显示选项',
      optNaturalScroll: '跟随自然滚动',
      optMacShortcuts: '使用 macOS 快捷键',
      optShowCursor: '显示远端光标',
      optShowHud: '显示网络状态 HUD',
      clipLabel: '双向剪贴板同步',
      clipPlaceholder: '在此查看拉取的远端剪贴板内容，或输入要推送到远端电脑的文本...',
      clipPull: '拉取电脑剪贴板',
      clipPush: '推送到电脑剪贴板',
      toolsLabel: '快捷工具与系统操作',
      openKeyDrawer: '虚拟键盘',
      openFileMgr: '文件传输',
      screenshotPng: '截屏保存 PNG',
      actShowDesktop: '显示桌面',
      actTaskMgr: '活动监视器/任务管理器',
      actLock: '锁屏',
      actReboot: '重启电脑',
      actShutdown: '关闭电源',
      textInputPh: '安全文本直输（支持中文/粘贴密码，发送即清空）...',
      sendText: '发送文本',
      sendTextEnter: '发送+回车',
      fileTitle: '远端文件传输',
      fileUp: '上级目录',
      fileRefresh: '刷新',
      fileGo: '前往',
      fileUpload: '上传本地文件',
      fileEmpty: '当前目录为空',
      fileFolder: '文件夹',
      fileDownload: '下载',
      confirmCancel: '取消',
      confirmRebootTitle: '确认重启远端电脑',
      confirmRebootDesc: '此操作将立即重启远端设备，当前远程桌面会话将会中断。确认继续？',
      confirmRebootBtn: '确认重启',
      confirmShutdownTitle: '确认关闭远端电脑',
      confirmShutdownDesc: '此操作将关闭远端设备电源，关机后需物理唤醒或远程开机才能再次连接。确认继续？',
      confirmShutdownBtn: '确认关机',
      toastConnected: '远程桌面已连接',
      toastDisconnected: '已断开远程桌面',
      toastClipPulled: '已拉取远端剪贴板并复制到本机',
      toastClipEmpty: '远端剪贴板为空',
      toastClipPushed: '已推送到远端电脑剪贴板',
      toastClipTooLarge: '剪贴板内容超过 30 KB 限制',
      toastTextSent: '已安全发送文本到远端',
      toastActionOk: '已执行系统操作',
      toastShotSaved: '已保存屏幕截图 PNG',
      toastShotEmpty: '暂无可保存的画面帧',
      toastUploadOk: '文件已上传到远端',
      toastUploadTooBig: '单个上传文件不能超过 256 MiB',
      toastDownloadOk: '文件下载已保存',
      toastDownloadTruncated: '文件较大已截断下载',
      toastViewOnlyBlocked: '当前为只看模式，已锁定远端输入'
    },
    en: {
      connecting: 'Connecting encrypted desktop stream...',
      cancel: 'Cancel',
      viewOnlyTag: 'View Only',
      controlTag: 'Controlling',
      annotatingTag: 'Annotating',
      clearAnnot: 'Clear Ink',
      exitAnnot: 'Exit Ink',
      resetZoom: 'Reset Zoom',
      keys: 'Keys',
      files: 'Files',
      fullscreen: 'Fullscreen',
      exitFullscreen: 'Exit Fullscreen',
      disconnect: 'Disconnect',
      leftBtn: 'L-Click',
      dragBtn: 'Drag',
      rightBtn: 'R-Click',
      ctrlTitle: 'Control Center',
      qualityLabel: 'Stream Quality',
      qAuto: 'Auto (72)',
      qRaw: 'Original (90)',
      qUltra: 'Ultra (78)',
      qHd: 'HD (60)',
      qSmooth: 'Smooth (42)',
      fpsLabel: 'Frame Rate',
      resLabel: 'Max Resolution',
      resOrig: 'Native (2560)',
      viewportLabel: 'Viewport Fit',
      scaleFit: 'Fit Screen',
      scaleActual: '1:1 Actual',
      scaleFill: 'Fill Stage',
      modeLabel: 'Session Mode',
      modeControl: 'Control',
      modeViewOnly: 'View Only',
      modeAnnotate: 'Annotate',
      touchLabel: 'Touch Pointer Mode',
      touchTrackpad: 'Trackpad Cursor',
      touchDirect: 'Direct Touch',
      periphLabel: 'Peripherals & HUD',
      optNaturalScroll: 'Natural Scrolling',
      optMacShortcuts: 'macOS Shortcuts',
      optShowCursor: 'Show Remote Cursor',
      optShowHud: 'Network HUD',
      clipLabel: 'Clipboard Sync',
      clipPlaceholder: 'Pulled remote clipboard text appears here, or type text to push...',
      clipPull: 'Pull Remote',
      clipPush: 'Push to Remote',
      toolsLabel: 'Tools & System Actions',
      openKeyDrawer: 'Keyboard',
      openFileMgr: 'Files',
      screenshotPng: 'Save PNG',
      actShowDesktop: 'Show Desktop',
      actTaskMgr: 'Task / Activity',
      actLock: 'Lock Screen',
      actReboot: 'Reboot',
      actShutdown: 'Shutdown',
      textInputPh: 'Secure text input (Unicode/password safe, cleared immediately)...',
      sendText: 'Send Text',
      sendTextEnter: 'Send + Enter',
      fileTitle: 'Remote File Transfer',
      fileUp: 'Up',
      fileRefresh: 'Refresh',
      fileGo: 'Go',
      fileUpload: 'Upload File',
      fileEmpty: 'Directory is empty',
      fileFolder: 'Folder',
      fileDownload: 'Download',
      confirmCancel: 'Cancel',
      confirmRebootTitle: 'Confirm Remote Reboot',
      confirmRebootDesc: 'This will immediately reboot the remote computer and close the active session.',
      confirmRebootBtn: 'Reboot Now',
      confirmShutdownTitle: 'Confirm Remote Shutdown',
      confirmShutdownDesc: 'This will power off the remote computer. Physical power-on may be required.',
      confirmShutdownBtn: 'Shutdown Now',
      toastConnected: 'Remote desktop connected',
      toastDisconnected: 'Remote desktop disconnected',
      toastClipPulled: 'Pulled remote clipboard to local clipboard',
      toastClipEmpty: 'Remote clipboard is empty',
      toastClipPushed: 'Pushed text to remote clipboard',
      toastClipTooLarge: 'Clipboard payload exceeds 30 KB limit',
      toastTextSent: 'Text sent securely',
      toastActionOk: 'System action executed',
      toastShotSaved: 'Screenshot saved as PNG',
      toastShotEmpty: 'No rendered frame available yet',
      toastUploadOk: 'File uploaded to remote computer',
      toastUploadTooBig: 'Upload exceeds 256 MiB limit',
      toastDownloadOk: 'File downloaded',
      toastDownloadTruncated: 'File was truncated due to size limit',
      toastViewOnlyBlocked: 'View-only mode is active; remote input is locked'
    }
  };

  function clamp(v, lo, hi) {
    return v < lo ? lo : (v > hi ? hi : v);
  }

  function safeGetLS(k, fallback) {
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        var val = localStorage.getItem(k);
        return val === null ? fallback : val;
      }
    } catch (_) {}
    return fallback;
  }

  function safeSetLS(k, v) {
    try {
      if (typeof localStorage !== 'undefined' && localStorage) {
        localStorage.setItem(k, String(v));
      }
    } catch (_) {}
  }

  function byId(id) {
    return typeof document !== 'undefined' ? document.getElementById(id) : null;
  }

  function clearEl(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function bytesToBase64(bytes) {
    var chunks = [];
    for (var i = 0; i < bytes.length; i += 0x8000) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
    }
    return btoa(chunks.join(''));
  }

  function base64ToBytes(b64) {
    if (!b64) return new Uint8Array(0);
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ByteLength(str) {
    var s = String(str || '');
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(s).length;
    }
    return unescape(encodeURIComponent(s)).length;
  }

  function formatBytes(n) {
    var v = Number(n || 0);
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + ' MB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function formatPeerProto(peer) {
    var raw = String((peer && peer.transport) || '').toLowerCase();
    if (raw === 'visiontcp') return 'VisionTCP';
    if (raw === 'tcp') return 'Real TCP';
    if (raw === 'webrtc') return 'WebRTC';
    if (peer && peer.lan) return 'LAN';
    return raw ? raw.toUpperCase() : 'Mesh';
  }

  function isTouchCapable() {
    if (typeof window === 'undefined') return false;
    return ('ontouchstart' in window) || (typeof navigator !== 'undefined' && navigator.maxTouchPoints > 0);
  }

  function create(options) {
    options = options || {};
    var API = options.api || global.AetherAPI;
    var onToast = typeof options.onToast === 'function' ? options.onToast : function () {};
    var onCloseCb = typeof options.onClose === 'function' ? options.onClose : function () {};
    var getPeerFn = typeof options.getPeer === 'function' ? options.getPeer : function () { return null; };

    var lang = (options.lang === 'en' || options.lang === 'zh') ? options.lang : 'zh';
    var active = false;
    var target = '';
    var peerInfo = null;
    var sessionId = '';
    var ws = null;
    var wsManualClose = false;
    var decodeBusy = false;
    var pendingFrame = null;

    var frameW = 0;
    var frameH = 0;
    var scaleMode = safeGetLS(STORAGE_KEYS.scaleMode, 'fit');
    var userZoom = 1;
    var panX = 0;
    var panY = 0;

    var quality = parseInt(safeGetLS(STORAGE_KEYS.quality, '72'), 10) || 72;
    var fps = parseInt(safeGetLS(STORAGE_KEYS.fps, '60'), 10) || 60;
    var maxWidth = parseInt(safeGetLS(STORAGE_KEYS.maxWidth, '1920'), 10) || 1920;
    var viewOnly = false;
    var annotateMode = false;
    var activeCodec = 'jpeg';
    var videoDecoder = null;
    var videoDecoderCodec = '';
    var videoWaitingKey = true;
    var lastKeyReqAt = 0;
    var pointerLocked = false;
    var canvasCtx = null;

    var defaultTouch = (API && API.getProfile && API.getProfile() === 'mobile') || isTouchCapable() ? 'trackpad' : 'direct';
    var controlMode = safeGetLS(STORAGE_KEYS.controlMode, defaultTouch);
    if (controlMode !== 'trackpad' && controlMode !== 'direct') controlMode = defaultTouch;

    var naturalScroll = safeGetLS(STORAGE_KEYS.naturalScroll, '1') !== '0';
    var macPref = safeGetLS(STORAGE_KEYS.macShortcuts, 'auto');
    var showCursor = safeGetLS(STORAGE_KEYS.showCursor, '1') !== '0';
    var hudVisible = safeGetLS(STORAGE_KEYS.hudVisible, '1') !== '0';

    var ctrlOpen = false;
    var keyDrawerOpen = false;
    var fileModalOpen = false;
    var fileTarget = '';
    var fileCurrentPath = '';
    var fileBusy = false;
    var confirmActionPending = '';

    var cursorX = 0.5;
    var cursorY = 0.5;
    var cursorFlashTimer = null;
    var dragLocked = false;
    var lastMoveSentAt = 0;
    var lastWheelSentAt = 0;
    var mouseDownButtons = new Set();
    var pressedKeys = new Set();
    var latchedMods = { ctrl: false, alt: false, shift: false, meta: false };

    var frameSamples = [];
    var measuredRttMs = 0;
    var hudTimer = null;

    var annotStrokes = [];
    var currentStroke = null;
    var annotDrawing = false;
    var resizeObserver = null;
    var boundEvents = false;

    var ballPos = loadBallPos();

    function tr(key) {
      var dict = I18N[lang] || I18N.zh;
      return dict[key] || I18N.zh[key] || key;
    }

    function useMacShortcuts() {
      if (macPref === '1') return true;
      if (macPref === '0') return false;
      var os = String((peerInfo && peerInfo.os) || '').toLowerCase();
      if (os) return os.indexOf('darwin') >= 0 || os.indexOf('mac') >= 0;
      return typeof navigator !== 'undefined' && navigator.platform && navigator.platform.indexOf('Mac') >= 0;
    }

    function loadBallPos() {
      try {
        var raw = safeGetLS(STORAGE_KEYS.ballPos, '');
        if (raw) {
          var obj = JSON.parse(raw);
          if (obj && typeof obj.xRatio === 'number' && typeof obj.yRatio === 'number') {
            return { xRatio: clamp(obj.xRatio, 0.02, 0.94), yRatio: clamp(obj.yRatio, 0.08, 0.88) };
          }
        }
      } catch (_) {}
      return { xRatio: 0.9, yRatio: 0.48 };
    }

    function saveBallPos() {
      safeSetLS(STORAGE_KEYS.ballPos, JSON.stringify(ballPos));
    }

    function getStageRect() {
      var stage = byId('uuDesktopStage');
      if (!stage) return { width: 1024, height: 640 };
      var r = stage.getBoundingClientRect();
      return {
        width: Math.max(240, r.width || stage.clientWidth || 1024),
        height: Math.max(180, r.height || stage.clientHeight || 640)
      };
    }

    function computeBaseSize() {
      var sr = getStageRect();
      var w = frameW > 0 ? frameW : 1280;
      var h = frameH > 0 ? frameH : 720;
      if (scaleMode === 'actual') {
        return { width: w, height: h };
      }
      var scale = scaleMode === 'fill'
        ? Math.max(sr.width / w, sr.height / h)
        : Math.min(sr.width / w, sr.height / h);
      if (!scale || !isFinite(scale) || scale <= 0) scale = 1;
      return {
        width: Math.max(120, Math.round(w * scale)),
        height: Math.max(90, Math.round(h * scale))
      };
    }

    function applyViewportLayout() {
      var box = byId('uuDesktopFrameBox');
      var canvas = byId('uuDesktopCanvas');
      var annot = byId('uuAnnotCanvas');
      if (!box || !canvas) return;
      var base = computeBaseSize();
      var renderW = Math.round(base.width * userZoom);
      var renderH = Math.round(base.height * userZoom);
      box.style.width = renderW + 'px';
      box.style.height = renderH + 'px';
      box.style.transform = 'translate3d(' + panX.toFixed(1) + 'px, ' + panY.toFixed(1) + 'px, 0)';
      if (annot) {
        if (annot.width !== renderW || annot.height !== renderH) {
          annot.width = renderW;
          annot.height = renderH;
        }
        redrawAnnotations();
      }
      updateVirtualCursorPos();
      updateTopMiniBar();
    }

    function updateVirtualCursorPos() {
      var cur = byId('uuVirtualCursor');
      if (!cur) return;
      var visible = active && !viewOnly && !annotateMode && controlMode === 'trackpad';
      cur.classList.toggle('is-hidden', !visible);
      if (!visible) return;
      cur.style.left = (cursorX * 100).toFixed(3) + '%';
      cur.style.top = (cursorY * 100).toFixed(3) + '%';
      cur.classList.toggle('dragging', dragLocked);
    }

    function flashVirtualCursor() {
      var cur = byId('uuVirtualCursor');
      if (!cur) return;
      cur.classList.add('clicking');
      clearTimeout(cursorFlashTimer);
      cursorFlashTimer = setTimeout(function () {
        if (cur) cur.classList.remove('clicking');
      }, 150);
    }

    function applyBallPosition() {
      var ball = byId('uuFloatBall');
      if (!ball || typeof window === 'undefined') return;
      var vw = window.innerWidth || 1024;
      var vh = window.innerHeight || 720;
      var size = 46;
      var left = Math.round(clamp(ballPos.xRatio * vw, 10, Math.max(10, vw - size - 10)));
      var top = Math.round(clamp(ballPos.yRatio * vh, 54, Math.max(54, vh - size - 20)));
      ball.style.left = left + 'px';
      ball.style.top = top + 'px';
    }

    function sendInput(ev) {
      if (!active) return;
      if (viewOnly && ev.kind !== 'release_all') return;
      var payload = Object.assign({}, ev);
      if (sessionId) payload.session_id = sessionId;
      if (ws && ws.readyState === 1) {
        try {
          ws.send(JSON.stringify(payload));
          return;
        } catch (_) {}
      }
      if (API && typeof API.sendDesktopInput === 'function' && target) {
        API.sendDesktopInput(target, sessionId, payload).catch(function () {});
      }
    }

    function activeModsArray(ev) {
      var set = new Set();
      if (latchedMods.ctrl) set.add('ctrl');
      if (latchedMods.alt) set.add('alt');
      if (latchedMods.shift) set.add('shift');
      if (latchedMods.meta) set.add('meta');
      if (ev) {
        if (ev.ctrlKey) set.add('ctrl');
        if (ev.altKey) set.add('alt');
        if (ev.shiftKey) set.add('shift');
        if (ev.metaKey) set.add('meta');
      }
      return Array.from(set);
    }

    function releaseAllInputs() {
      var hadAny = pressedKeys.size > 0 || mouseDownButtons.size > 0 || dragLocked ||
        latchedMods.ctrl || latchedMods.alt || latchedMods.shift || latchedMods.meta;
      pressedKeys.clear();
      mouseDownButtons.clear();
      dragLocked = false;
      latchedMods.ctrl = false;
      latchedMods.alt = false;
      latchedMods.shift = false;
      latchedMods.meta = false;
      updateKeyDrawerUI();
      updateVirtualCursorPos();
      updateQuickMouseButtons();
      if (active && hadAny) {
        sendInput({ kind: 'release_all' });
      }
    }

    function syncHUD() {
      var hud = byId('uuHudCapsule');
      if (!hud) return;
      hud.classList.toggle('is-hidden', !active || !hudVisible);
      if (!active || !hudVisible) return;

      var now = Date.now();
      var cutoff = now - 2000;
      while (frameSamples.length > 0 && frameSamples[0].t < cutoff) {
        frameSamples.shift();
      }
      var fpsVal = 0;
      var kbpsVal = 0;
      if (frameSamples.length > 0) {
        var spanMs = Math.max(500, now - frameSamples[0].t);
        fpsVal = Math.round((frameSamples.length * 1000) / spanMs);
        var sumBytes = 0;
        for (var i = 0; i < frameSamples.length; i++) sumBytes += frameSamples[i].bytes;
        kbpsVal = Math.round((sumBytes / 1024) / (spanMs / 1000));
      }

      var fpsEl = byId('uuHudFps');
      var rttEl = byId('uuHudRtt');
      var bwEl = byId('uuHudBitrate');
      var resEl = byId('uuHudRes');
      var protoEl = byId('uuHudProto');
      var modeEl = byId('uuHudMode');

      if (fpsEl) fpsEl.textContent = fpsVal + ' FPS';
      if (rttEl) rttEl.textContent = measuredRttMs > 0 ? (measuredRttMs + ' ms') : '— ms';
      if (bwEl) {
        bwEl.textContent = kbpsVal >= 1024 ? ((kbpsVal * 8 / 1024).toFixed(1) + ' Mbps') : (kbpsVal + ' KB/s');
      }
      if (resEl) resEl.textContent = (frameW && frameH) ? (frameW + '×' + frameH) : '--×--';
      if (protoEl) {
        var codecTag = activeCodec === 'h264' ? 'H.264 HW' : 'JPEG';
        protoEl.textContent = codecTag + ' · ' + formatPeerProto(peerInfo);
      }
      if (modeEl) {
        if (annotateMode) modeEl.textContent = tr('annotatingTag');
        else if (viewOnly) modeEl.textContent = tr('viewOnlyTag');
        else modeEl.textContent = tr('controlTag');
        modeEl.className = 'uu-hud-mode ' + (viewOnly ? 'is-view' : (annotateMode ? 'is-annot' : 'is-ctrl'));
      }
    }

    function updateTopMiniBar() {
      var targetEl = byId('uuMiniTarget');
      if (targetEl) targetEl.textContent = target || '—';

      var clearBtn = byId('uuMiniClearAnnotBtn');
      if (clearBtn) {
        clearBtn.classList.toggle('is-hidden', !annotateMode && annotStrokes.length === 0);
        clearBtn.textContent = tr('clearAnnot');
      }

      var exitAnnotBtn = byId('uuMiniExitAnnotBtn');
      if (exitAnnotBtn) {
        exitAnnotBtn.classList.toggle('is-hidden', !annotateMode);
        exitAnnotBtn.textContent = tr('exitAnnot');
      }

      var resetZoomBtn = byId('uuMiniResetZoomBtn');
      if (resetZoomBtn) {
        var zoomed = Math.abs(userZoom - 1) > 0.04 || Math.abs(panX) > 4 || Math.abs(panY) > 4;
        resetZoomBtn.classList.toggle('is-hidden', !zoomed);
        resetZoomBtn.textContent = tr('resetZoom');
      }

      var fsBtn = byId('uuQuickFsBtn');
      if (fsBtn) {
        var isFs = typeof document !== 'undefined' && Boolean(document.fullscreenElement);
        fsBtn.textContent = isFs ? tr('exitFullscreen') : tr('fullscreen');
      }
      var plBtn = byId('uuMiniPointerLockBtn');
      if (plBtn) {
        var canLock = typeof document !== 'undefined' && typeof HTMLElement !== 'undefined' &&
          Boolean(HTMLElement.prototype.requestPointerLock) && !viewOnly && !annotateMode;
        plBtn.classList.toggle('is-hidden', !canLock);
        plBtn.classList.toggle('uu-mini-accent', pointerLocked);
        plBtn.textContent = pointerLocked ? '解锁鼠标' : '锁鼠标';
      }
    }

    function updateQuickMouseButtons() {
      var box = byId('uuQuickMouseBtns');
      if (!box) return;
      var show = active && !viewOnly && !annotateMode && controlMode === 'trackpad';
      box.classList.toggle('is-hidden', !show);
      var dragBtn = byId('uuBtnDragLock');
      if (dragBtn) {
        dragBtn.classList.toggle('active', dragLocked);
        dragBtn.textContent = tr('dragBtn');
      }
      if (byId('uuBtnLeftClick')) byId('uuBtnLeftClick').textContent = tr('leftBtn');
      if (byId('uuBtnRightClick')) byId('uuBtnRightClick').textContent = tr('rightBtn');
    }

    function updateControlPanelUI() {
      var panel = byId('uuControlPanel');
      if (panel) panel.classList.toggle('is-hidden', !ctrlOpen);

      if (byId('uuCtrlTitle')) byId('uuCtrlTitle').textContent = target ? (target + ' · ' + tr('ctrlTitle')) : tr('ctrlTitle');
      if (byId('uuCtrlProto')) byId('uuCtrlProto').textContent = formatPeerProto(peerInfo);

      var markGroup = function (selector, attr, val) {
        if (typeof document === 'undefined') return;
        document.querySelectorAll(selector).forEach(function (btn) {
          btn.classList.toggle('active', String(btn.getAttribute(attr)) === String(val));
        });
      };

      markGroup('#uuQualityGroup .uu-opt-btn', 'data-quality', quality);
      markGroup('#uuFpsGroup .uu-opt-btn', 'data-fps', fps);
      markGroup('#uuWidthGroup .uu-opt-btn', 'data-max-width', maxWidth);
      markGroup('#uuScaleGroup .uu-opt-btn', 'data-scale', scaleMode);
      markGroup('#uuTouchGroup .uu-opt-btn', 'data-touch-mode', controlMode);

      if (byId('uuModeControlBtn')) byId('uuModeControlBtn').classList.toggle('active', !viewOnly && !annotateMode);
      if (byId('uuModeViewOnlyBtn')) byId('uuModeViewOnlyBtn').classList.toggle('active', viewOnly && !annotateMode);
      if (byId('uuModeAnnotateBtn')) byId('uuModeAnnotateBtn').classList.toggle('active', annotateMode);
      if (byId('uuCtrlClearAnnotBtn')) byId('uuCtrlClearAnnotBtn').classList.toggle('is-hidden', annotStrokes.length === 0 && !annotateMode);

      if (byId('uuChkNaturalScroll')) byId('uuChkNaturalScroll').checked = naturalScroll;
      if (byId('uuChkMacShortcuts')) byId('uuChkMacShortcuts').checked = useMacShortcuts();
      if (byId('uuChkShowCursor')) byId('uuChkShowCursor').checked = showCursor;
      if (byId('uuChkShowHud')) byId('uuChkShowHud').checked = hudVisible;

      var annotCanvas = byId('uuAnnotCanvas');
      if (annotCanvas) {
        annotCanvas.classList.toggle('is-annotating', annotateMode);
      }
      updateVirtualCursorPos();
      updateQuickMouseButtons();
      updateTopMiniBar();
      syncHUD();
    }

    function updateKeyDrawerUI() {
      var drawer = byId('uuKeyDrawer');
      if (drawer) drawer.classList.toggle('is-hidden', !active || !keyDrawerOpen);
      var stage = byId('uuDesktopStage');
      if (stage) stage.classList.toggle('with-key-drawer', active && keyDrawerOpen);

      if (typeof document !== 'undefined') {
        document.querySelectorAll('#uuModRow .uu-key-chip').forEach(function (btn) {
          var m = btn.getAttribute('data-mod');
          btn.classList.toggle('active', Boolean(m && latchedMods[m]));
          if (m === 'meta') {
            btn.textContent = useMacShortcuts() ? '⌘ Cmd' : '❖ Win';
          }
        });

        var mac = useMacShortcuts();
        var comboLabels = {
          copy: mac ? 'Cmd+C' : 'Ctrl+C',
          paste: mac ? 'Cmd+V' : 'Ctrl+V',
          select_all: mac ? 'Cmd+A' : 'Ctrl+A',
          undo: mac ? 'Cmd+Z' : 'Ctrl+Z',
          spotlight: mac ? 'Cmd+Space' : 'Win',
          alt_tab: 'Alt+Tab',
          ctrl_alt_del: 'Ctrl+Alt+Del'
        };
        document.querySelectorAll('#uuComboRow .uu-key-chip').forEach(function (btn) {
          var cid = btn.getAttribute('data-combo-id');
          if (cid && comboLabels[cid]) {
            btn.textContent = comboLabels[cid];
          }
        });
      }
    }

    function applyTranslations() {
      if (typeof document === 'undefined') return;
      var textMap = {
        uuConnectLabel: 'connecting',
        uuCancelConnectBtn: 'cancel',
        uuMiniKeyBtn: 'keys',
        uuMiniFilesBtn: 'files',
        uuQuickDisconnectBtn: 'disconnect',
        uuCtrlDisconnectBtn: 'disconnect',
        uuLblQuality: 'qualityLabel',
        uuLblFps: 'fpsLabel',
        uuLblWidth: 'resLabel',
        uuLblScale: 'viewportLabel',
        uuLblMode: 'modeLabel',
        uuLblTouch: 'touchLabel',
        uuLblPeriph: 'periphLabel',
        uuLblClip: 'clipLabel',
        uuLblTools: 'toolsLabel',
        uuModeControlBtn: 'modeControl',
        uuModeViewOnlyBtn: 'modeViewOnly',
        uuModeAnnotateBtn: 'modeAnnotate',
        uuCtrlClearAnnotBtn: 'clearAnnot',
        uuTouchTrackpadBtn: 'touchTrackpad',
        uuTouchDirectBtn: 'touchDirect',
        uuTxtNaturalScroll: 'optNaturalScroll',
        uuTxtMacShortcuts: 'optMacShortcuts',
        uuTxtShowCursor: 'optShowCursor',
        uuTxtShowHud: 'optShowHud',
        uuClipPullBtn: 'clipPull',
        uuClipPushBtn: 'clipPush',
        uuCtrlKeyboardBtn: 'openKeyDrawer',
        uuCtrlFilesBtn: 'openFileMgr',
        uuCtrlScreenshotBtn: 'screenshotPng',
        uuCtrlShowDesktopBtn: 'actShowDesktop',
        uuCtrlTaskMgrBtn: 'actTaskMgr',
        uuCtrlLockBtn: 'actLock',
        uuCtrlRebootBtn: 'actReboot',
        uuCtrlShutdownBtn: 'actShutdown',
        uuCtrlFullscreenBtn: 'fullscreen',
        uuCtrlResetZoomBtn: 'resetZoom',
        uuSendTextBtn: 'sendText',
        uuSendTextEnterBtn: 'sendTextEnter',
        uuFileModalTitle: 'fileTitle',
        uuFileUpBtn: 'fileUp',
        uuFileRefreshBtn: 'fileRefresh',
        uuFileGoBtn: 'fileGo',
        uuFileUploadBtn: 'fileUpload',
        uuConfirmCancelBtn: 'confirmCancel'
      };
      var id;
      for (id in textMap) {
        if (Object.prototype.hasOwnProperty.call(textMap, id) && byId(id)) {
          byId(id).textContent = tr(textMap[id]);
        }
      }

      var qMap = { '72': 'qAuto', '90': 'qRaw', '78': 'qUltra', '60': 'qHd', '42': 'qSmooth' };
      document.querySelectorAll('#uuQualityGroup .uu-opt-btn').forEach(function (b) {
        var k = qMap[b.getAttribute('data-quality')];
        if (k) b.textContent = tr(k);
      });
      var origW = document.querySelector('#uuWidthGroup .uu-opt-btn[data-max-width="2560"]');
      if (origW) origW.textContent = tr('resOrig');

      var sMap = { fit: 'scaleFit', actual: 'scaleActual', fill: 'scaleFill' };
      document.querySelectorAll('#uuScaleGroup .uu-opt-btn').forEach(function (b) {
        var k = sMap[b.getAttribute('data-scale')];
        if (k) b.textContent = tr(k);
      });

      if (byId('uuTextInput')) byId('uuTextInput').placeholder = tr('textInputPh');
      if (byId('uuClipInput')) byId('uuClipInput').placeholder = tr('clipPlaceholder');

      updateControlPanelUI();
      updateKeyDrawerUI();
    }

    function redrawAnnotations() {
      var annot = byId('uuAnnotCanvas');
      if (!annot || typeof annot.getContext !== 'function') return;
      var ctx = annot.getContext('2d');
      if (!ctx) return;
      var w = annot.width;
      var h = annot.height;
      ctx.clearRect(0, 0, w, h);
      if (!annotStrokes.length) return;

      ctx.save();
      ctx.strokeStyle = '#ff3b5c';
      ctx.lineWidth = Math.max(3, Math.round(Math.min(w, h) * 0.005));
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      ctx.shadowColor = 'rgba(255, 59, 92, 0.85)';
      ctx.shadowBlur = 10;

      for (var i = 0; i < annotStrokes.length; i++) {
        var pts = annotStrokes[i];
        if (!pts || pts.length < 1) continue;
        ctx.beginPath();
        ctx.moveTo(pts[0].x * w, pts[0].y * h);
        if (pts.length === 1) {
          ctx.lineTo(pts[0].x * w + 0.5, pts[0].y * h + 0.5);
        } else {
          for (var j = 1; j < pts.length; j++) {
            ctx.lineTo(pts[j].x * w, pts[j].y * h);
          }
        }
        ctx.stroke();
      }
      ctx.restore();
    }

    function clearAnnotations() {
      annotStrokes = [];
      currentStroke = null;
      redrawAnnotations();
      updateControlPanelUI();
    }

    function getLowLatencyCanvasCtx(canvas) {
      if (!canvas || typeof canvas.getContext !== 'function') return null;
      if (canvasCtx && canvasCtx.canvas === canvas) return canvasCtx;
      try {
        canvasCtx = canvas.getContext('2d', { desynchronized: true, alpha: false }) || canvas.getContext('2d');
      } catch (_) {
        canvasCtx = canvas.getContext('2d');
      }
      return canvasCtx;
    }

    function drawBitmapToCanvas(bmp, w, h) {
      var canvas = byId('uuDesktopCanvas');
      var ctx = getLowLatencyCanvasCtx(canvas);
      if (!canvas || !ctx) return;

      var sizeChanged = (canvas.width !== w || canvas.height !== h || frameW !== w || frameH !== h);
      if (sizeChanged) {
        canvas.width = w;
        canvas.height = h;
        frameW = w;
        frameH = h;
        applyViewportLayout();
      }
      ctx.drawImage(bmp, 0, 0, w, h);

      var mask = byId('uuConnectMask');
      if (mask && !mask.classList.contains('is-hidden')) {
        mask.classList.add('is-hidden');
      }
    }

    function canUseWebCodecsH264() {
      return typeof global.VideoDecoder === 'function' && typeof global.EncodedVideoChunk === 'function';
    }

    function requestRemoteKeyframe() {
      var now = Date.now();
      if (now - lastKeyReqAt < 250) return;
      lastKeyReqAt = now;
      if (ws && ws.readyState === 1) {
        try {
          ws.send(JSON.stringify({ kind: 'request_keyframe', session_id: sessionId }));
        } catch (_) {}
      }
    }

    function hex2(b) {
      var s = (b & 0xff).toString(16);
      return s.length < 2 ? ('0' + s) : s;
    }

    // Parse SPS NALU (type 7) inside an Annex-B IDR frame to build the exact WebCodecs avc1.PPCCLL codec string.
    function parseAnnexBSPSCodec(u8) {
      for (var i = 0; i + 7 < u8.length; i++) {
        if (u8[i] === 0 && u8[i + 1] === 0) {
          var startLen = 0;
          if (u8[i + 2] === 1) startLen = 3;
          else if (u8[i + 2] === 0 && u8[i + 3] === 1) startLen = 4;
          if (startLen > 0) {
            var nalPos = i + startLen;
            if (nalPos + 3 < u8.length && (u8[nalPos] & 0x1f) === 7) {
              return 'avc1.' + hex2(u8[nalPos + 1]) + hex2(u8[nalPos + 2]) + hex2(u8[nalPos + 3]);
            }
          }
        }
      }
      return 'avc1.4d0032';
    }

    function resetVideoDecoder() {
      if (videoDecoder) {
        try { videoDecoder.close(); } catch (_) {}
        videoDecoder = null;
      }
      videoDecoderCodec = '';
      videoWaitingKey = true;
    }

    function ensureVideoDecoder(codecStr) {
      if (!canUseWebCodecsH264()) return false;
      if (videoDecoder && videoDecoder.state === 'configured' && videoDecoderCodec === codecStr) {
        return true;
      }
      resetVideoDecoder();
      try {
        videoDecoder = new global.VideoDecoder({
          output: function (videoFrame) {
            try {
              if (active) {
                var w = videoFrame.displayWidth || videoFrame.codedWidth || frameW || 1280;
                var h = videoFrame.displayHeight || videoFrame.codedHeight || frameH || 720;
                drawBitmapToCanvas(videoFrame, w, h);
              }
            } finally {
              videoFrame.close();
            }
          },
          error: function () {
            resetVideoDecoder();
            requestRemoteKeyframe();
          }
        });
        videoDecoder.configure({
          codec: codecStr,
          optimizeForLatency: true,
          hardwareAcceleration: 'prefer-hardware'
        });
        videoDecoderCodec = codecStr;
        videoWaitingKey = true;
        return true;
      } catch (_) {
        resetVideoDecoder();
        return false;
      }
    }

    function decodeH264AEDVFrame(u8, isKey, tsUS, byteCount) {
      frameSamples.push({ t: Date.now(), bytes: byteCount });
      activeCodec = 'h264';
      if (videoWaitingKey && !isKey) {
        requestRemoteKeyframe();
        return;
      }
      if (isKey) {
        var codecStr = parseAnnexBSPSCodec(u8);
        if (!ensureVideoDecoder(codecStr)) {
          // Hardware H.264 decoder unavailable at runtime: hot-fallback to binary JPEG.
          hotUpdateStream({ codec: 'jpeg' });
          return;
        }
      }
      if (!videoDecoder || videoDecoder.state !== 'configured') {
        requestRemoteKeyframe();
        return;
      }
      // Guard against decode queue buildup under heavy GPU load: drop non-key delta & recover on next IDR.
      if (!isKey && videoDecoder.decodeQueueSize > 4) {
        videoWaitingKey = true;
        requestRemoteKeyframe();
        return;
      }
      try {
        var chunk = new global.EncodedVideoChunk({
          type: isKey ? 'key' : 'delta',
          timestamp: tsUS >= 0 ? tsUS : Date.now() * 1000,
          data: u8
        });
        videoDecoder.decode(chunk);
        if (isKey) videoWaitingKey = false;
      } catch (_) {
        resetVideoDecoder();
        requestRemoteKeyframe();
      }
    }

    function handleAEDVBinaryPacket(u8) {
      if (!u8 || u8.length < 26) return false;
      if (u8[0] !== 0x41 || u8[1] !== 0x45 || u8[2] !== 0x44 || u8[3] !== 0x56) return false;
      var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
      var codec = u8[4];
      var isKey = (u8[5] & 0x01) !== 0;
      var hiTS = dv.getUint32(14, false);
      var loTS = dv.getUint32(18, false);
      var tsUS = hiTS * 4294967296 + loTS;
      var payloadLen = dv.getUint32(22, false);
      if (payloadLen <= 0 || 26 + payloadLen > u8.length) return true;
      var payload = u8.subarray(26, 26 + payloadLen);

      if (codec === 1) {
        decodeH264AEDVFrame(payload, isKey, tsUS, payloadLen);
        return true;
      }
      if (codec === 2) {
        activeCodec = 'jpeg';
        pendingFrame = new Blob([payload], { type: 'image/jpeg' });
        pumpFrameQueue();
        return true;
      }
      return true;
    }

    function decodeAndDrawBlob(blob, byteCount) {
      frameSamples.push({ t: Date.now(), bytes: byteCount || blob.size || 0 });
      if (typeof createImageBitmap === 'function') {
        return createImageBitmap(blob).then(function (bmp) {
          if (active) {
            drawBitmapToCanvas(bmp, bmp.width, bmp.height);
          }
          if (typeof bmp.close === 'function') bmp.close();
        }).catch(function () {});
      }
      if (typeof Image !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        return new Promise(function (resolve) {
          var url = URL.createObjectURL(blob);
          var img = new Image();
          img.onload = function () {
            if (active) {
              drawBitmapToCanvas(img, img.naturalWidth || img.width, img.naturalHeight || img.height);
            }
            URL.revokeObjectURL(url);
            resolve();
          };
          img.onerror = function () {
            URL.revokeObjectURL(url);
            resolve();
          };
          img.src = url;
        });
      }
      return Promise.resolve();
    }

    function handleIncomingFramePayload(raw) {
      if (typeof raw === 'string') {
        var msg;
        try {
          msg = JSON.parse(raw);
        } catch (_) {
          return Promise.resolve();
        }
        if (!msg || typeof msg !== 'object') return Promise.resolve();
        if (msg.session_id && sessionId && msg.session_id !== sessionId) return Promise.resolve();
        var b64 = msg.data_b64 || msg.content_base64 || '';
        if (!b64) return Promise.resolve();
        var bytes = base64ToBytes(b64);
        if (!bytes.length) return Promise.resolve();
        if (typeof Blob !== 'undefined') {
          return decodeAndDrawBlob(new Blob([bytes], { type: 'image/jpeg' }), bytes.length);
        }
        return Promise.resolve();
      }

      if (typeof Blob !== 'undefined' && raw instanceof Blob) {
        return decodeAndDrawBlob(raw, raw.size || 0);
      }

      if (typeof ArrayBuffer !== 'undefined' && raw instanceof ArrayBuffer) {
        var u8 = new Uint8Array(raw);
        if (!u8.length) return Promise.resolve();
        if (u8[0] === 0x7b && typeof TextDecoder !== 'undefined') {
          return handleIncomingFramePayload(new TextDecoder().decode(u8));
        }
        if (typeof Blob !== 'undefined') {
          return decodeAndDrawBlob(new Blob([u8], { type: 'image/jpeg' }), u8.length);
        }
      }
      return Promise.resolve();
    }

    function pumpFrameQueue() {
      if (decodeBusy || !pendingFrame || !active) return;
      var next = pendingFrame;
      pendingFrame = null;
      decodeBusy = true;
      handleIncomingFramePayload(next).finally(function () {
        decodeBusy = false;
        if (pendingFrame && active) {
          pumpFrameQueue();
        }
      });
    }

    function connectWebSocket() {
      if (ws) {
        wsManualClose = true;
        try { ws.close(); } catch (_) {}
        ws = null;
      }
      if (!API || typeof API.desktopWSURL !== 'function' || typeof WebSocket === 'undefined') return;
      wsManualClose = false;
      var url = API.desktopWSURL(target, sessionId);
      var sock = new WebSocket(url);
      sock.binaryType = 'arraybuffer';
      sock.onopen = function () {
        if (activeCodec === 'h264') {
          requestRemoteKeyframe();
        }
        syncHUD();
      };
      sock.onmessage = function (ev) {
        if (!active) return;
        if (ev.data instanceof ArrayBuffer) {
          var u8 = new Uint8Array(ev.data);
          if (handleAEDVBinaryPacket(u8)) return;
        }
        pendingFrame = ev.data;
        pumpFrameQueue();
      };
      sock.onclose = function () {
        if (ws === sock) ws = null;
        if (active && !wsManualClose) {
          onToast(tr('toastDisconnected'));
          close();
        }
      };
      sock.onerror = function () {};
      ws = sock;
    }

    async function hotUpdateStream(patch) {
      patch = patch || {};
      if (patch.quality !== undefined) {
        quality = Number(patch.quality);
        safeSetLS(STORAGE_KEYS.quality, quality);
      }
      if (patch.fps !== undefined) {
        fps = Number(patch.fps);
        safeSetLS(STORAGE_KEYS.fps, fps);
      }
      if (patch.maxWidth !== undefined) {
        maxWidth = Number(patch.maxWidth);
        safeSetLS(STORAGE_KEYS.maxWidth, maxWidth);
      }
      if (patch.viewOnly !== undefined) {
        viewOnly = Boolean(patch.viewOnly);
        if (viewOnly) releaseAllInputs();
      }
      if (patch.showCursor !== undefined) {
        showCursor = Boolean(patch.showCursor);
        safeSetLS(STORAGE_KEYS.showCursor, showCursor ? '1' : '0');
      }
      updateControlPanelUI();
      if (!active || !target || !API || typeof API.startDesktop !== 'function') return;

      try {
        var t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        var reqCodec = patch.codec !== undefined ? patch.codec : (canUseWebCodecsH264() ? 'h264' : 'jpeg');
        var r = await API.startDesktop(target, {
          fps: fps,
          quality: quality,
          max_width: maxWidth,
          view_only: viewOnly,
          show_cursor: showCursor,
          codec: reqCodec
        });
        var t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        measuredRttMs = Math.max(1, Math.round(t1 - t0));
        if (r && r.codec) activeCodec = r.codec;
        if (r && r.session_id && r.session_id !== sessionId) {
          sessionId = r.session_id;
          connectWebSocket();
        } else if (activeCodec === 'h264') {
          requestRemoteKeyframe();
        }
        syncHUD();
      } catch (err) {
        onToast((err && err.message) || String(err));
      }
    }

    async function open(targetOrPeer, opts) {
      opts = opts || {};
      var nextTarget = typeof targetOrPeer === 'string'
        ? targetOrPeer.trim()
        : String((targetOrPeer && targetOrPeer.node_id) || '').trim();
      if (!nextTarget) {
        onToast('请先选择目标设备');
        return;
      }

      if (active) {
        await close(true);
      }

      target = nextTarget;
      peerInfo = (typeof targetOrPeer === 'object' && targetOrPeer) ? targetOrPeer : (getPeerFn(nextTarget) || { node_id: nextTarget });

      if (opts.quality !== undefined) quality = Number(opts.quality) || quality;
      if (opts.fps !== undefined) fps = Number(opts.fps) || fps;
      if (opts.maxWidth !== undefined || opts.max_width !== undefined) {
        maxWidth = Number(opts.maxWidth || opts.max_width) || maxWidth;
      }
      viewOnly = Boolean(opts.viewOnly || opts.view_only);
      annotateMode = false;
      userZoom = 1;
      panX = 0;
      panY = 0;
      cursorX = 0.5;
      cursorY = 0.5;
      frameW = 0;
      frameH = 0;
      frameSamples = [];
      measuredRttMs = 0;
      annotStrokes = [];
      ctrlOpen = false;
      keyDrawerOpen = false;

      var overlay = byId('uuDesktopOverlay');
      if (overlay) {
        overlay.classList.remove('is-hidden');
        overlay.setAttribute('aria-hidden', 'false');
      }
      var mask = byId('uuConnectMask');
      if (mask) mask.classList.remove('is-hidden');
      if (byId('uuConnectTarget')) byId('uuConnectTarget').textContent = target;

      active = true;
      applyTranslations();
      applyBallPosition();
      applyViewportLayout();
      updateControlPanelUI();
      updateKeyDrawerUI();

      clearInterval(hudTimer);
      hudTimer = setInterval(syncHUD, 450);

      try {
        resetVideoDecoder();
        var t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        var preferredCodec = opts.codec || (canUseWebCodecsH264() ? 'h264' : 'jpeg');
        var r = await API.startDesktop(target, {
          fps: fps,
          quality: quality,
          max_width: maxWidth,
          view_only: viewOnly,
          show_cursor: showCursor,
          codec: preferredCodec
        });
        var t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        measuredRttMs = Math.max(1, Math.round(t1 - t0));
        if (!active) return;

        sessionId = (r && r.session_id) || '';
        activeCodec = (r && r.codec) || 'jpeg';
        if (r && r.width && r.height) {
          frameW = r.width;
          frameH = r.height;
          var canvas = byId('uuDesktopCanvas');
          if (canvas) {
            canvas.width = frameW;
            canvas.height = frameH;
          }
          applyViewportLayout();
        }
        connectWebSocket();
        syncHUD();
        if (overlay && typeof overlay.focus === 'function') {
          overlay.focus();
        }
        onToast(tr('toastConnected') + ' · ' + target);
      } catch (err) {
        onToast((err && err.message) || String(err));
        await close(true);
      }
    }

    async function close(silent) {
      if (!active && !ws) return;
      releaseAllInputs();
      active = false;
      ctrlOpen = false;
      keyDrawerOpen = false;
      annotateMode = false;
      clearInterval(hudTimer);
      hudTimer = null;
      pendingFrame = null;
      decodeBusy = false;
      resetVideoDecoder();
      if (typeof document !== 'undefined' && document.pointerLockElement && typeof document.exitPointerLock === 'function') {
        try { document.exitPointerLock(); } catch (_) {}
      }
      pointerLocked = false;

      if (ws) {
        wsManualClose = true;
        try { ws.close(); } catch (_) {}
        ws = null;
      }

      var prevTarget = target;
      var prevSid = sessionId;
      target = '';
      sessionId = '';

      if (prevTarget && API && typeof API.stopDesktop === 'function') {
        API.stopDesktop(prevTarget, prevSid).catch(function () {});
      }

      if (typeof document !== 'undefined' && document.fullscreenElement && typeof document.exitFullscreen === 'function') {
        try { document.exitFullscreen(); } catch (_) {}
      }

      var overlay = byId('uuDesktopOverlay');
      if (overlay) {
        overlay.classList.add('is-hidden');
        overlay.setAttribute('aria-hidden', 'true');
      }
      if (!silent) onToast(tr('toastDisconnected'));
      onCloseCb();
    }

    function saveScreenshotPNG() {
      var canvas = byId('uuDesktopCanvas');
      if (!canvas || !frameW || !frameH) {
        onToast(tr('toastShotEmpty'));
        return;
      }
      var exportCanvas = canvas;
      if (annotStrokes.length > 0 && typeof document !== 'undefined') {
        exportCanvas = document.createElement('canvas');
        exportCanvas.width = canvas.width;
        exportCanvas.height = canvas.height;
        var ctx = exportCanvas.getContext('2d');
        if (ctx) {
          ctx.drawImage(canvas, 0, 0);
          var annot = byId('uuAnnotCanvas');
          if (annot) ctx.drawImage(annot, 0, 0, exportCanvas.width, exportCanvas.height);
        }
      }
      var ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      var filename = 'aether-' + (target || 'desktop') + '-' + ts + '.png';

      var triggerDownload = function (href) {
        var a = document.createElement('a');
        a.href = href;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        onToast(tr('toastShotSaved'));
      };

      if (typeof exportCanvas.toBlob === 'function' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        exportCanvas.toBlob(function (blob) {
          if (!blob) return;
          var url = URL.createObjectURL(blob);
          triggerDownload(url);
          setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
        }, 'image/png');
      } else if (typeof exportCanvas.toDataURL === 'function') {
        triggerDownload(exportCanvas.toDataURL('image/png'));
      }
    }

    async function pullClipboard() {
      if (!target || !API || typeof API.desktopClipboard !== 'function') return;
      try {
        var t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        var r = await API.desktopClipboard(target, 'get');
        measuredRttMs = Math.max(1, Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0));
        syncHUD();
        var text = (r && r.text) || '';
        if (byId('uuClipInput')) byId('uuClipInput').value = text;
        if (!text) {
          onToast(tr('toastClipEmpty'));
          return;
        }
        if (typeof API.nativeCopyText === 'function') {
          await API.nativeCopyText(text);
        }
        onToast(tr('toastClipPulled'));
      } catch (err) {
        onToast((err && err.message) || String(err));
      }
    }

    async function pushClipboard() {
      if (!target || !API || typeof API.desktopClipboard !== 'function') return;
      var inp = byId('uuClipInput');
      var text = inp ? inp.value : '';
      if (!text && typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
        try {
          text = await navigator.clipboard.readText();
          if (inp && text) inp.value = text;
        } catch (_) {}
      }
      if (utf8ByteLength(text) > 30 * 1024) {
        onToast(tr('toastClipTooLarge'));
        return;
      }
      try {
        var t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
        await API.desktopClipboard(target, 'set', text);
        measuredRttMs = Math.max(1, Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0));
        syncHUD();
        onToast(tr('toastClipPushed'));
      } catch (err) {
        onToast((err && err.message) || String(err));
      }
    }

    function requestSystemAction(action) {
      if (!target || !API || typeof API.desktopAction !== 'function') return;
      if (action === 'reboot' || action === 'shutdown') {
        confirmActionPending = action;
        var modal = byId('uuConfirmModal');
        if (byId('uuConfirmTitle')) {
          byId('uuConfirmTitle').textContent = tr(action === 'reboot' ? 'confirmRebootTitle' : 'confirmShutdownTitle') + ' · ' + target;
        }
        if (byId('uuConfirmDesc')) {
          byId('uuConfirmDesc').textContent = tr(action === 'reboot' ? 'confirmRebootDesc' : 'confirmShutdownDesc');
        }
        if (byId('uuConfirmOkBtn')) {
          byId('uuConfirmOkBtn').textContent = tr(action === 'reboot' ? 'confirmRebootBtn' : 'confirmShutdownBtn');
        }
        if (modal) modal.classList.add('open');
        return;
      }
      executeSystemAction(action, false);
    }

    async function executeSystemAction(action, confirmFlag) {
      if (!target || !API || typeof API.desktopAction !== 'function') return;
      try {
        var r = await API.desktopAction(target, action, Boolean(confirmFlag));
        onToast((r && r.message) || tr('toastActionOk'));
      } catch (err) {
        onToast((err && err.message) || String(err));
      }
    }

    /* ==================== Built-in File Transfer ==================== */
    function joinRemotePath(base, name) {
      var b = String(base || '');
      var n = String(name || '').replace(/^[/\\]+/, '');
      if (!b) return n;
      var sep = b.indexOf('\\') >= 0 && b.indexOf('/') < 0 ? '\\' : '/';
      if (b.slice(-1) === '/' || b.slice(-1) === '\\') return b + n;
      return b + sep + n;
    }

    function parentRemotePath(cur) {
      var p = String(cur || '').trim();
      if (!p || p === '/' || /^[A-Za-z]:\\?$/.test(p)) return p || '/';
      var sep = p.indexOf('\\') >= 0 && p.indexOf('/') < 0 ? '\\' : '/';
      p = p.replace(/[/\\]+$/, '');
      var idx = p.lastIndexOf(sep);
      if (idx < 0) return '';
      if (idx === 0) return '/';
      var up = p.slice(0, idx);
      if (/^[A-Za-z]:$/.test(up)) return up + '\\';
      return up;
    }

    function renderBreadcrumbs(pathStr) {
      var bc = byId('uuFileBreadcrumbs');
      if (!bc || typeof document === 'undefined') return;
      clearEl(bc);
      var p = String(pathStr || '/');
      var isWin = p.indexOf('\\') >= 0 && p.indexOf('/') < 0;
      var sep = isWin ? '\\' : '/';
      var parts = p.split(sep).filter(Boolean);
      var crumbs = [];
      if (!isWin) {
        crumbs.push({ label: '/', path: '/' });
        var acc = '';
        for (var i = 0; i < parts.length; i++) {
          acc += '/' + parts[i];
          crumbs.push({ label: parts[i], path: acc });
        }
      } else {
        var accW = '';
        for (var j = 0; j < parts.length; j++) {
          if (j === 0 && /^[A-Za-z]:$/.test(parts[j])) {
            accW = parts[j] + '\\';
            crumbs.push({ label: parts[j] + '\\', path: accW });
          } else {
            accW = joinRemotePath(accW, parts[j]);
            crumbs.push({ label: parts[j], path: accW });
          }
        }
      }

      crumbs.forEach(function (c, idx) {
        if (idx > 0) {
          var s = document.createElement('span');
          s.className = 'uu-crumb-sep';
          s.textContent = '›';
          bc.appendChild(s);
        }
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'uu-crumb-btn';
        btn.textContent = c.label;
        btn.addEventListener('click', function () {
          loadFileList(c.path);
        });
        bc.appendChild(btn);
      });
    }

    async function loadFileList(pathStr) {
      if (!fileTarget || !API || typeof API.listFiles !== 'function' || fileBusy) return;
      fileBusy = true;
      var statusEl = byId('uuFileStatusText');
      if (statusEl) statusEl.textContent = '...';
      try {
        var r = await API.listFiles(fileTarget, pathStr == null ? fileCurrentPath : pathStr);
        fileCurrentPath = r.path || pathStr || '/';
        if (byId('uuFilePathInput')) byId('uuFilePathInput').value = fileCurrentPath;
        renderBreadcrumbs(fileCurrentPath);
        renderFileEntries(r.entries || []);
        if (statusEl) {
          var cnt = r.entries ? r.entries.length : 0;
          var cntLabel = (lang === 'en') ? (cnt + (cnt === 1 ? ' item' : ' items')) : ('共 ' + cnt + ' 项');
          statusEl.textContent = cntLabel + (r.via ? (' · ' + r.via) : '');
        }
      } catch (err) {
        if (statusEl) statusEl.textContent = (err && err.message) || String(err);
        onToast((err && err.message) || String(err));
      } finally {
        fileBusy = false;
      }
    }

    function renderFileEntries(entries) {
      var list = byId('uuFileList');
      if (!list || typeof document === 'undefined') return;
      clearEl(list);
      if (!entries.length) {
        var empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = tr('fileEmpty');
        list.appendChild(empty);
        return;
      }

      var sorted = entries.slice().sort(function (a, b) {
        if (Boolean(a.is_dir) !== Boolean(b.is_dir)) return a.is_dir ? -1 : 1;
        return String(a.name || '').localeCompare(String(b.name || ''));
      });

      sorted.forEach(function (entry) {
        var row = document.createElement('div');
        row.className = 'uu-file-row';

        var left = document.createElement('button');
        left.type = 'button';
        left.className = 'uu-file-main';

        var icon = document.createElement('span');
        icon.className = 'uu-file-icon ' + (entry.is_dir ? 'is-dir' : 'is-file');
        var ns = 'http://www.w3.org/2000/svg';
        var svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('width', '16');
        svg.setAttribute('height', '16');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.9');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        if (entry.is_dir) {
          var pFolder = document.createElementNS(ns, 'path');
          pFolder.setAttribute('d', 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z');
          svg.appendChild(pFolder);
        } else {
          var pDoc = document.createElementNS(ns, 'path');
          pDoc.setAttribute('d', 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z');
          var pFold = document.createElementNS(ns, 'polyline');
          pFold.setAttribute('points', '14 2 14 8 20 8');
          svg.appendChild(pDoc);
          svg.appendChild(pFold);
        }
        icon.appendChild(svg);

        var info = document.createElement('div');
        info.className = 'uu-file-info';
        var nameEl = document.createElement('div');
        nameEl.className = 'uu-file-name';
        nameEl.textContent = entry.name || '';
        var metaEl = document.createElement('div');
        metaEl.className = 'uu-file-meta';
        metaEl.textContent = (entry.is_dir ? tr('fileFolder') : formatBytes(entry.size)) + (entry.mod_time ? (' · ' + entry.mod_time) : '');

        info.appendChild(nameEl);
        info.appendChild(metaEl);
        left.appendChild(icon);
        left.appendChild(info);
        row.appendChild(left);

        var fullPath = joinRemotePath(fileCurrentPath, entry.name);
        if (entry.is_dir) {
          left.addEventListener('click', function () {
            loadFileList(fullPath);
          });
        } else {
          left.addEventListener('click', function () {
            downloadRemoteFile(fullPath, entry.name);
          });
          var dlBtn = document.createElement('button');
          dlBtn.type = 'button';
          dlBtn.className = 'btn btn-xs btn-ghost';
          dlBtn.textContent = tr('fileDownload');
          dlBtn.addEventListener('click', function () {
            downloadRemoteFile(fullPath, entry.name);
          });
          row.appendChild(dlBtn);
        }

        list.appendChild(row);
      });
    }

    async function downloadRemoteFile(remotePath, filename) {
      if (!fileTarget || !API) return;
      var statusEl = byId('uuFileStatusText');
      if (statusEl) statusEl.textContent = filename + ' ...';
      try {
        var blob, byteLen = 0, truncated = false;
        if (typeof API.downloadFileStream === 'function') {
          var sr = await API.downloadFileStream(fileTarget, remotePath);
          blob = sr.blob;
          byteLen = blob ? blob.size : sr.size;
          truncated = Boolean(sr.truncated);
        } else if (typeof API.readFile === 'function') {
          var r = await API.readFile(fileTarget, remotePath);
          var bytes = base64ToBytes(r.content_base64 || '');
          blob = new Blob([bytes], { type: 'application/octet-stream' });
          byteLen = bytes.length;
          truncated = Boolean(r.truncated);
        }
        if (blob && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function' && typeof document !== 'undefined') {
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url;
          a.download = filename || 'download.bin';
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          setTimeout(function () { URL.revokeObjectURL(url); }, 2500);
        }
        onToast(truncated ? tr('toastDownloadTruncated') : (tr('toastDownloadOk') + ': ' + filename));
        if (statusEl) statusEl.textContent = filename + ' (' + formatBytes(byteLen) + ')';
      } catch (err) {
        onToast((err && err.message) || String(err));
        if (statusEl) statusEl.textContent = (err && err.message) || String(err);
      }
    }

    async function uploadLocalFiles(fileList) {
      if (!fileList || !fileList.length || !fileTarget || !API) return;
      var statusEl = byId('uuFileStatusText');
      for (var i = 0; i < fileList.length; i++) {
        var f = fileList[i];
        if (f.size > 256 * 1024 * 1024) {
          onToast(tr('toastUploadTooBig') + ': ' + f.name);
          continue;
        }
        if (statusEl) statusEl.textContent = f.name + ' ...';
        try {
          var remotePath = joinRemotePath(fileCurrentPath || '/', f.name);
          if (typeof API.uploadFileStream === 'function') {
            await API.uploadFileStream(fileTarget, remotePath, f);
          } else {
            var buf = await f.arrayBuffer();
            var b64 = bytesToBase64(new Uint8Array(buf));
            await API.writeFile(fileTarget, remotePath, b64, { create_dirs: true });
          }
          onToast(tr('toastUploadOk') + ': ' + f.name);
        } catch (err) {
          onToast((err && err.message) || String(err));
        }
      }
      loadFileList(fileCurrentPath);
    }

    function openFileManager(customTarget, initialPath) {
      var tgt = String(customTarget || target || '').trim();
      if (!tgt) {
        onToast('请先选择目标设备');
        return;
      }
      fileTarget = tgt;
      fileCurrentPath = initialPath != null ? String(initialPath) : '';
      fileModalOpen = true;
      if (byId('uuFileTargetLabel')) byId('uuFileTargetLabel').textContent = fileTarget;
      var modal = byId('uuFileModal');
      if (modal) modal.classList.add('open');
      loadFileList(fileCurrentPath);
    }

    function closeFileManager() {
      fileModalOpen = false;
      var modal = byId('uuFileModal');
      if (modal) modal.classList.remove('open');
    }

    /* ==================== Pointer, Touch & Keyboard Input ==================== */
    function normCanvasPoint(clientX, clientY) {
      var canvas = byId('uuDesktopCanvas');
      if (!canvas) return { x: 0.5, y: 0.5 };
      var rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return { x: 0.5, y: 0.5 };
      return {
        x: clamp((clientX - rect.left) / rect.width, 0, 1),
        y: clamp((clientY - rect.top) / rect.height, 0, 1)
      };
    }

    function sendNormalizedMove(x, y, force) {
      var now = Date.now();
      if (!force && now - lastMoveSentAt < 4) return;
      lastMoveSentAt = now;
      sendInput({ kind: 'move', x: x, y: y });
    }

    function sendRelativeGamingMove(dxPx, dyPx) {
      if (!dxPx && !dyPx) return;
      var w = Math.max(frameW || 1280, 640);
      var h = Math.max(frameH || 720, 360);
      sendInput({ kind: 'rel_move', dx: clamp(dxPx / w, -0.5, 0.5), dy: clamp(dyPx / h, -0.5, 0.5) });
    }

    function bindStageInteractions() {
      var stage = byId('uuDesktopStage');
      var canvas = byId('uuDesktopCanvas');
      var annot = byId('uuAnnotCanvas');
      if (!stage || !canvas) return;

      stage.addEventListener('contextmenu', function (e) { e.preventDefault(); });

      // Annotation drawing (single pointer on annot canvas)
      if (annot) {
        annot.addEventListener('pointerdown', function (e) {
          if (!active || !annotateMode) return;
          if (e.pointerType === 'touch' && e.isPrimary === false) return;
          e.preventDefault();
          e.stopPropagation();
          annotDrawing = true;
          if (typeof annot.setPointerCapture === 'function') {
            try { annot.setPointerCapture(e.pointerId); } catch (_) {}
          }
          var pt = normCanvasPoint(e.clientX, e.clientY);
          currentStroke = [pt];
          annotStrokes.push(currentStroke);
          redrawAnnotations();
          updateTopMiniBar();
        });
        annot.addEventListener('pointermove', function (e) {
          if (!annotDrawing || !currentStroke) return;
          e.preventDefault();
          e.stopPropagation();
          currentStroke.push(normCanvasPoint(e.clientX, e.clientY));
          redrawAnnotations();
        });
        var endAnnot = function (e) {
          if (!annotDrawing) return;
          e.stopPropagation();
          annotDrawing = false;
          currentStroke = null;
          updateControlPanelUI();
        };
        annot.addEventListener('pointerup', endAnnot);
        annot.addEventListener('pointercancel', endAnnot);
      }

      // Desktop mouse interactions (Direct mode)
      canvas.addEventListener('mousemove', function (e) {
        if (!active || viewOnly || annotateMode || controlMode !== 'direct') return;
        if (pointerLocked) {
          sendRelativeGamingMove(e.movementX || 0, e.movementY || 0);
          return;
        }
        var p = normCanvasPoint(e.clientX, e.clientY);
        cursorX = p.x;
        cursorY = p.y;
        sendNormalizedMove(p.x, p.y, false);
      });
      if (typeof document !== 'undefined') {
        document.addEventListener('pointerlockchange', function () {
          pointerLocked = Boolean(document.pointerLockElement && document.pointerLockElement === canvas);
          updateTopMiniBar();
        });
      }
      var plBtn = byId('uuMiniPointerLockBtn');
      if (plBtn) {
        plBtn.addEventListener('click', function () {
          if (!active || viewOnly || annotateMode) return;
          if (pointerLocked) {
            if (typeof document !== 'undefined' && typeof document.exitPointerLock === 'function') {
              try { document.exitPointerLock(); } catch (_) {}
            }
          } else if (canvas && typeof canvas.requestPointerLock === 'function') {
            try { canvas.requestPointerLock(); } catch (_) {}
          }
        });
      }
      canvas.addEventListener('mousedown', function (e) {
        if (!active || viewOnly || annotateMode || controlMode !== 'direct') return;
        e.preventDefault();
        var overlay = byId('uuDesktopOverlay');
        if (overlay && typeof overlay.focus === 'function') overlay.focus();
        var p = normCanvasPoint(e.clientX, e.clientY);
        cursorX = p.x;
        cursorY = p.y;
        mouseDownButtons.add(e.button);
        sendInput({ kind: 'down', x: p.x, y: p.y, button: e.button, modifiers: activeModsArray(e) });
      });
      global.addEventListener('mouseup', function (e) {
        if (!active || mouseDownButtons.size === 0) return;
        if (!mouseDownButtons.has(e.button)) return;
        mouseDownButtons.delete(e.button);
        var p = normCanvasPoint(e.clientX, e.clientY);
        sendInput({ kind: 'up', x: p.x, y: p.y, button: e.button, modifiers: activeModsArray(e) });
      });

      stage.addEventListener('wheel', function (e) {
        if (!active || annotateMode) return;
        e.preventDefault();
        if (viewOnly) {
          panX = clamp(panX - e.deltaX, -1400, 1400);
          panY = clamp(panY - e.deltaY, -1400, 1400);
          applyViewportLayout();
          return;
        }
        var p = controlMode === 'trackpad' ? { x: cursorX, y: cursorY } : normCanvasPoint(e.clientX, e.clientY);
        var sign = naturalScroll ? 1 : -1;
        sendInput({
          kind: 'wheel',
          x: p.x,
          y: p.y,
          delta_x: Math.round(e.deltaX * sign),
          delta_y: Math.round(e.deltaY * sign)
        });
      }, { passive: false });

      // Mobile / Touch Gesture State Machine (Trackpad Virtual Cursor + Direct Touch + Pinch Zoom)
      var t1Active = false;
      var t1StartX = 0;
      var t1StartY = 0;
      var t1LastX = 0;
      var t1LastY = 0;
      var t1StartAt = 0;
      var t1Moved = false;
      var t1Dragging = false;
      var t1LongTimer = null;
      var lastTapAt = 0;
      var lastTapX = 0;
      var lastTapY = 0;

      var t2Active = false;
      var t2StartDist = 0;
      var t2LastDist = 0;
      var t2StartCX = 0;
      var t2StartCY = 0;
      var t2LastCX = 0;
      var t2LastCY = 0;
      var t2StartAt = 0;
      var t2Moved = false;
      var t2Zooming = false;

      function touchDist(a, b) {
        var dx = a.clientX - b.clientX;
        var dy = a.clientY - b.clientY;
        return Math.sqrt(dx * dx + dy * dy);
      }

      function clearT1Timer() {
        if (t1LongTimer) {
          clearTimeout(t1LongTimer);
          t1LongTimer = null;
        }
      }

      stage.addEventListener('touchstart', function (e) {
        if (!active || annotateMode) return;
        if (e.target && e.target.closest && e.target.closest('.uu-ignore-stage-touch')) return;
        e.preventDefault();

        var touches = e.touches;
        if (touches.length === 1) {
          var t = touches[0];
          t2Active = false;
          t1Active = true;
          t1StartX = t.clientX;
          t1StartY = t.clientY;
          t1LastX = t.clientX;
          t1LastY = t.clientY;
          t1StartAt = Date.now();
          t1Moved = false;
          t1Dragging = false;
          clearT1Timer();

          if (!viewOnly) {
            t1LongTimer = setTimeout(function () {
              if (!t1Active || t1Moved || viewOnly) return;
              t1Dragging = true;
              if (controlMode === 'direct') {
                var p = normCanvasPoint(t1LastX, t1LastY);
                cursorX = p.x;
                cursorY = p.y;
                sendInput({ kind: 'move', x: cursorX, y: cursorY });
              }
              sendInput({ kind: 'down', x: cursorX, y: cursorY, button: 0, modifiers: activeModsArray() });
              flashVirtualCursor();
              updateVirtualCursorPos();
            }, 420);
          }
        } else if (touches.length === 2) {
          clearT1Timer();
          if (t1Dragging) {
            sendInput({ kind: 'up', x: cursorX, y: cursorY, button: 0 });
            t1Dragging = false;
          }
          t1Active = false;
          t2Active = true;
          var a = touches[0];
          var b = touches[1];
          t2StartDist = touchDist(a, b);
          t2LastDist = t2StartDist;
          t2StartCX = (a.clientX + b.clientX) * 0.5;
          t2StartCY = (a.clientY + b.clientY) * 0.5;
          t2LastCX = t2StartCX;
          t2LastCY = t2StartCY;
          t2StartAt = Date.now();
          t2Moved = false;
          t2Zooming = false;
        } else {
          clearT1Timer();
          t1Active = false;
        }
      }, { passive: false });

      stage.addEventListener('touchmove', function (e) {
        if (!active || annotateMode) return;
        if (e.target && e.target.closest && e.target.closest('.uu-ignore-stage-touch')) return;
        e.preventDefault();
        var touches = e.touches;

        if (touches.length === 1 && t1Active) {
          var t = touches[0];
          var dx = t.clientX - t1LastX;
          var dy = t.clientY - t1LastY;
          t1LastX = t.clientX;
          t1LastY = t.clientY;
          if (!t1Moved && Math.hypot(t.clientX - t1StartX, t.clientY - t1StartY) > 7) {
            t1Moved = true;
            clearT1Timer();
          }

          if (viewOnly) {
            if (userZoom > 1.01) {
              panX = clamp(panX + dx, -1400, 1400);
              panY = clamp(panY + dy, -1400, 1400);
              applyViewportLayout();
            }
            return;
          }

          if (controlMode === 'trackpad') {
            var box = byId('uuDesktopFrameBox');
            var rect = box ? box.getBoundingClientRect() : getStageRect();
            var speed = Math.hypot(dx, dy);
            var accel = speed > 14 ? 1.55 : (speed > 6 ? 1.25 : 1.0);
            var refW = Math.max(240, Math.min(rect.width || 360, 720));
            var refH = Math.max(180, Math.min(rect.height || 260, 520));
            cursorX = clamp(cursorX + (dx * accel) / refW, 0, 1);
            cursorY = clamp(cursorY + (dy * accel) / refH, 0, 1);
            updateVirtualCursorPos();
            sendNormalizedMove(cursorX, cursorY, false);
          } else if (t1Dragging) {
            var p = normCanvasPoint(t.clientX, t.clientY);
            cursorX = p.x;
            cursorY = p.y;
            sendNormalizedMove(cursorX, cursorY, false);
          } else if (userZoom > 1.02) {
            panX = clamp(panX + dx, -1400, 1400);
            panY = clamp(panY + dy, -1400, 1400);
            applyViewportLayout();
          }
        } else if (touches.length === 2 && t2Active) {
          var a = touches[0];
          var b = touches[1];
          var dist = touchDist(a, b);
          var cx = (a.clientX + b.clientX) * 0.5;
          var cy = (a.clientY + b.clientY) * 0.5;
          var dcx = cx - t2LastCX;
          var dcy = cy - t2LastCY;
          t2LastCX = cx;
          t2LastCY = cy;

          if (!t2Moved && (Math.hypot(cx - t2StartCX, cy - t2StartCY) > 9 || Math.abs(dist - t2StartDist) > 12)) {
            t2Moved = true;
          }

          var distRatio = t2StartDist > 1 ? (dist / t2StartDist) : 1;
          if (!t2Zooming && (Math.abs(dist - t2StartDist) > 24 || distRatio < 0.85 || distRatio > 1.17 || viewOnly)) {
            t2Zooming = true;
          }

          if (t2Zooming) {
            if (t2LastDist > 0) {
              userZoom = clamp(userZoom * (dist / t2LastDist), 0.75, 4.0);
            }
            t2LastDist = dist;
            panX = clamp(panX + dcx, -1600, 1600);
            panY = clamp(panY + dcy, -1600, 1600);
            applyViewportLayout();
          } else if (!viewOnly) {
            var now = Date.now();
            if (now - lastWheelSentAt >= 32) {
              lastWheelSentAt = now;
              var sign = naturalScroll ? -1 : 1;
              sendInput({
                kind: 'wheel',
                x: cursorX,
                y: cursorY,
                delta_x: Math.round(dcx * 3 * sign),
                delta_y: Math.round(dcy * 3 * sign)
              });
            }
          }
        }
      }, { passive: false });

      stage.addEventListener('touchend', function (e) {
        if (!active || annotateMode) return;
        if (e.target && e.target.closest && e.target.closest('.uu-ignore-stage-touch')) return;
        clearT1Timer();
        var now = Date.now();

        if (t2Active && e.touches.length === 0) {
          t2Active = false;
          if (!t2Moved && !viewOnly && (now - t2StartAt) < 340) {
            var rp = controlMode === 'trackpad'
              ? { x: cursorX, y: cursorY }
              : normCanvasPoint(t2StartCX, t2StartCY);
            sendInput({ kind: 'move', x: rp.x, y: rp.y });
            sendInput({ kind: 'down', x: rp.x, y: rp.y, button: 2, modifiers: activeModsArray() });
            sendInput({ kind: 'up', x: rp.x, y: rp.y, button: 2, modifiers: activeModsArray() });
            flashVirtualCursor();
          }
          return;
        }

        if (t1Active && e.touches.length === 0) {
          t1Active = false;
          if (t1Dragging) {
            t1Dragging = false;
            sendInput({ kind: 'up', x: cursorX, y: cursorY, button: 0, modifiers: activeModsArray() });
            updateVirtualCursorPos();
            return;
          }
          if (!t1Moved && !viewOnly && (now - t1StartAt) < 320) {
            var pt = controlMode === 'trackpad'
              ? { x: cursorX, y: cursorY }
              : normCanvasPoint(t1StartX, t1StartY);
            cursorX = pt.x;
            cursorY = pt.y;
            updateVirtualCursorPos();

            var isDouble = (now - lastTapAt) < 300 && Math.hypot(t1StartX - lastTapX, t1StartY - lastTapY) < 42;
            sendInput({ kind: 'move', x: pt.x, y: pt.y });
            if (isDouble) {
              lastTapAt = 0;
              sendInput({ kind: 'dblclick', x: pt.x, y: pt.y, button: 0, modifiers: activeModsArray() });
            } else {
              lastTapAt = now;
              lastTapX = t1StartX;
              lastTapY = t1StartY;
              sendInput({ kind: 'down', x: pt.x, y: pt.y, button: 0, modifiers: activeModsArray() });
              sendInput({ kind: 'up', x: pt.x, y: pt.y, button: 0, modifiers: activeModsArray() });
            }
            flashVirtualCursor();
          }
        }
      }, { passive: false });

      stage.addEventListener('touchcancel', function () {
        clearT1Timer();
        if (t1Dragging) {
          sendInput({ kind: 'up', x: cursorX, y: cursorY, button: 0 });
        }
        t1Active = false;
        t1Dragging = false;
        t2Active = false;
        updateVirtualCursorPos();
      });
    }

    function bindFloatingBall() {
      var ball = byId('uuFloatBall');
      if (!ball) return;
      var dragging = false;
      var moved = false;
      var pid = null;
      var startX = 0;
      var startY = 0;
      var origLeft = 0;
      var origTop = 0;

      ball.addEventListener('pointerdown', function (e) {
        if (!active) return;
        e.preventDefault();
        e.stopPropagation();
        dragging = true;
        moved = false;
        pid = e.pointerId;
        startX = e.clientX;
        startY = e.clientY;
        var rect = ball.getBoundingClientRect();
        origLeft = rect.left;
        origTop = rect.top;
        if (typeof ball.setPointerCapture === 'function') {
          try { ball.setPointerCapture(pid); } catch (_) {}
        }
      });

      ball.addEventListener('pointermove', function (e) {
        if (!dragging || e.pointerId !== pid) return;
        var dx = e.clientX - startX;
        var dy = e.clientY - startY;
        if (!moved && Math.hypot(dx, dy) > 6) moved = true;
        if (!moved) return;
        var vw = (typeof window !== 'undefined' && window.innerWidth) || 1024;
        var vh = (typeof window !== 'undefined' && window.innerHeight) || 720;
        var nx = clamp(origLeft + dx, 8, Math.max(8, vw - 54));
        var ny = clamp(origTop + dy, 50, Math.max(50, vh - 60));
        ball.style.left = nx + 'px';
        ball.style.top = ny + 'px';
        ballPos = { xRatio: nx / vw, yRatio: ny / vh };
      });

      var endDrag = function (e) {
        if (!dragging || e.pointerId !== pid) return;
        dragging = false;
        pid = null;
        if (moved) {
          saveBallPos();
        } else {
          ctrlOpen = !ctrlOpen;
          updateControlPanelUI();
        }
      };
      ball.addEventListener('pointerup', endDrag);
      ball.addEventListener('pointercancel', endDrag);
    }

    function bindGlobalKeyboard() {
      if (typeof document === 'undefined') return;

      document.addEventListener('keydown', function (e) {
        if (!active) return;
        var keyLower = String(e.key || '').toLowerCase();

        // Viewer hotkeys work anytime overlay is active
        if (e.ctrlKey && e.altKey && !e.metaKey) {
          if (keyLower === 'm') {
            e.preventDefault();
            ctrlOpen = !ctrlOpen;
            updateControlPanelUI();
            return;
          }
          if (keyLower === 'g') {
            e.preventDefault();
            hudVisible = !hudVisible;
            safeSetLS(STORAGE_KEYS.hudVisible, hudVisible ? '1' : '0');
            updateControlPanelUI();
            return;
          }
          if (keyLower === 'f') {
            e.preventDefault();
            if (fileModalOpen) closeFileManager();
            else openFileManager(target);
            return;
          }
        }

        if (confirmActionPending || fileModalOpen) return;
        var tag = e.target && e.target.tagName ? e.target.tagName.toUpperCase() : '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;

        if (ctrlOpen && e.key === 'Escape') {
          e.preventDefault();
          ctrlOpen = false;
          updateControlPanelUI();
          return;
        }
        if (viewOnly) return;

        e.preventDefault();
        pressedKeys.add(e.code || e.key);
        sendInput({
          kind: 'key',
          key: e.key,
          code: e.code || '',
          pressed: true,
          modifiers: activeModsArray(e)
        });
      });

      document.addEventListener('keyup', function (e) {
        if (!active || viewOnly) return;
        var tag = e.target && e.target.tagName ? e.target.tagName.toUpperCase() : '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
        e.preventDefault();
        pressedKeys.delete(e.code || e.key);
        sendInput({
          kind: 'key',
          key: e.key,
          code: e.code || '',
          pressed: false,
          modifiers: activeModsArray(e)
        });
      });

      var layoutRafId = 0;
      var scheduleViewportSync = function () {
        if (!active || layoutRafId) return;
        if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
          layoutRafId = window.requestAnimationFrame(function () {
            layoutRafId = 0;
            if (!active) return;
            applyBallPosition();
            applyViewportLayout();
          });
        } else {
          applyBallPosition();
          applyViewportLayout();
        }
      };

      if (typeof window !== 'undefined') {
        window.addEventListener('blur', releaseAllInputs);
        window.addEventListener('resize', scheduleViewportSync, { passive: true });
        window.addEventListener('orientationchange', function () {
          if (!active) return;
          setTimeout(scheduleViewportSync, 120);
        });
      }
      document.addEventListener('visibilitychange', function () {
        if (document.hidden) releaseAllInputs();
      });
      document.addEventListener('fullscreenchange', updateTopMiniBar);
    }

    function bindControlDOM() {
      if (boundEvents || typeof document === 'undefined') return;
      boundEvents = true;

      bindStageInteractions();
      bindFloatingBall();
      bindGlobalKeyboard();

      if (typeof ResizeObserver !== 'undefined' && byId('uuDesktopStage')) {
        var roRaf = 0;
        resizeObserver = new ResizeObserver(function () {
          if (!active || roRaf) return;
          if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
            roRaf = window.requestAnimationFrame(function () {
              roRaf = 0;
              if (active) applyViewportLayout();
            });
          } else {
            applyViewportLayout();
          }
        });
        resizeObserver.observe(byId('uuDesktopStage'));
      }

      var onClick = function (id, fn) {
        var el = byId(id);
        if (el) el.addEventListener('click', fn);
      };

      onClick('uuCancelConnectBtn', function () { close(); });
      onClick('uuQuickDisconnectBtn', function () { close(); });
      onClick('uuCtrlDisconnectBtn', function () { close(); });
      onClick('uuCtrlCloseBtn', function () {
        ctrlOpen = false;
        updateControlPanelUI();
      });
      onClick('uuMiniKeyBtn', function () {
        keyDrawerOpen = !keyDrawerOpen;
        updateKeyDrawerUI();
        applyViewportLayout();
      });
      onClick('uuKeyDrawerCloseBtn', function () {
        keyDrawerOpen = false;
        updateKeyDrawerUI();
        applyViewportLayout();
      });
      onClick('uuMiniFilesBtn', function () { openFileManager(target); });
      onClick('uuCtrlFilesBtn', function () {
        ctrlOpen = false;
        updateControlPanelUI();
        openFileManager(target);
      });
      onClick('uuMiniClearAnnotBtn', clearAnnotations);
      onClick('uuCtrlClearAnnotBtn', clearAnnotations);
      onClick('uuMiniExitAnnotBtn', function () {
        annotateMode = false;
        updateControlPanelUI();
      });
      onClick('uuMiniResetZoomBtn', function () {
        userZoom = 1;
        panX = 0;
        panY = 0;
        applyViewportLayout();
      });
      onClick('uuCtrlResetZoomBtn', function () {
        userZoom = 1;
        panX = 0;
        panY = 0;
        applyViewportLayout();
      });

      var toggleFs = function () {
        var overlay = byId('uuDesktopOverlay');
        if (!overlay) return;
        if (document.fullscreenElement) {
          if (document.exitFullscreen) document.exitFullscreen();
        } else if (overlay.requestFullscreen) {
          overlay.requestFullscreen();
        }
      };
      onClick('uuQuickFsBtn', toggleFs);
      onClick('uuCtrlFullscreenBtn', toggleFs);

      // Quick floating mouse buttons
      onClick('uuBtnLeftClick', function (e) {
        e.stopPropagation();
        if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
        sendInput({ kind: 'move', x: cursorX, y: cursorY });
        sendInput({ kind: 'down', x: cursorX, y: cursorY, button: 0, modifiers: activeModsArray() });
        sendInput({ kind: 'up', x: cursorX, y: cursorY, button: 0, modifiers: activeModsArray() });
        flashVirtualCursor();
      });
      onClick('uuBtnRightClick', function (e) {
        e.stopPropagation();
        if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
        sendInput({ kind: 'move', x: cursorX, y: cursorY });
        sendInput({ kind: 'down', x: cursorX, y: cursorY, button: 2, modifiers: activeModsArray() });
        sendInput({ kind: 'up', x: cursorX, y: cursorY, button: 2, modifiers: activeModsArray() });
        flashVirtualCursor();
      });
      onClick('uuBtnDragLock', function (e) {
        e.stopPropagation();
        if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
        dragLocked = !dragLocked;
        sendInput({ kind: 'move', x: cursorX, y: cursorY });
        sendInput({ kind: dragLocked ? 'down' : 'up', x: cursorX, y: cursorY, button: 0, modifiers: activeModsArray() });
        updateQuickMouseButtons();
        updateVirtualCursorPos();
      });

      // Stream hot options
      document.querySelectorAll('#uuQualityGroup .uu-opt-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          hotUpdateStream({ quality: parseInt(btn.getAttribute('data-quality'), 10) || 72 });
        });
      });
      document.querySelectorAll('#uuFpsGroup .uu-opt-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          hotUpdateStream({ fps: parseInt(btn.getAttribute('data-fps'), 10) || 15 });
        });
      });
      document.querySelectorAll('#uuWidthGroup .uu-opt-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          hotUpdateStream({ maxWidth: parseInt(btn.getAttribute('data-max-width'), 10) || 1280 });
        });
      });
      document.querySelectorAll('#uuScaleGroup .uu-opt-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          scaleMode = btn.getAttribute('data-scale') || 'fit';
          safeSetLS(STORAGE_KEYS.scaleMode, scaleMode);
          userZoom = 1;
          panX = 0;
          panY = 0;
          applyViewportLayout();
          updateControlPanelUI();
        });
      });
      document.querySelectorAll('#uuTouchGroup .uu-opt-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          controlMode = btn.getAttribute('data-touch-mode') || 'trackpad';
          safeSetLS(STORAGE_KEYS.controlMode, controlMode);
          updateControlPanelUI();
        });
      });

      onClick('uuModeControlBtn', function () {
        annotateMode = false;
        hotUpdateStream({ viewOnly: false });
      });
      onClick('uuModeViewOnlyBtn', function () {
        annotateMode = false;
        hotUpdateStream({ viewOnly: true });
      });
      onClick('uuModeAnnotateBtn', function () {
        annotateMode = !annotateMode;
        updateControlPanelUI();
      });

      if (byId('uuChkNaturalScroll')) {
        byId('uuChkNaturalScroll').addEventListener('change', function (e) {
          naturalScroll = Boolean(e.target.checked);
          safeSetLS(STORAGE_KEYS.naturalScroll, naturalScroll ? '1' : '0');
        });
      }
      if (byId('uuChkMacShortcuts')) {
        byId('uuChkMacShortcuts').addEventListener('change', function (e) {
          macPref = e.target.checked ? '1' : '0';
          safeSetLS(STORAGE_KEYS.macShortcuts, macPref);
          updateKeyDrawerUI();
        });
      }
      if (byId('uuChkShowCursor')) {
        byId('uuChkShowCursor').addEventListener('change', function (e) {
          hotUpdateStream({ showCursor: Boolean(e.target.checked) });
        });
      }
      if (byId('uuChkShowHud')) {
        byId('uuChkShowHud').addEventListener('change', function (e) {
          hudVisible = Boolean(e.target.checked);
          safeSetLS(STORAGE_KEYS.hudVisible, hudVisible ? '1' : '0');
          syncHUD();
        });
      }

      onClick('uuClipPullBtn', pullClipboard);
      onClick('uuClipPushBtn', pushClipboard);
      onClick('uuCtrlKeyboardBtn', function () {
        ctrlOpen = false;
        keyDrawerOpen = true;
        updateControlPanelUI();
        updateKeyDrawerUI();
        applyViewportLayout();
      });
      onClick('uuCtrlScreenshotBtn', saveScreenshotPNG);
      onClick('uuCtrlShowDesktopBtn', function () { requestSystemAction('show_desktop'); });
      onClick('uuCtrlTaskMgrBtn', function () { requestSystemAction('task_manager'); });
      onClick('uuCtrlLockBtn', function () { requestSystemAction('lock'); });
      onClick('uuCtrlRebootBtn', function () { requestSystemAction('reboot'); });
      onClick('uuCtrlShutdownBtn', function () { requestSystemAction('shutdown'); });

      // Confirmation modal
      onClick('uuConfirmCancelBtn', function () {
        confirmActionPending = '';
        if (byId('uuConfirmModal')) byId('uuConfirmModal').classList.remove('open');
      });
      onClick('uuConfirmOkBtn', function () {
        var act = confirmActionPending;
        confirmActionPending = '';
        if (byId('uuConfirmModal')) byId('uuConfirmModal').classList.remove('open');
        if (act) executeSystemAction(act, true);
      });

      // Virtual keyboard & safe text drawer
      var sendSafeText = function (withEnter) {
        if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
        var inp = byId('uuTextInput');
        if (!inp) return;
        var val = inp.value || '';
        inp.value = '';
        if (val) {
          sendInput({ kind: 'text', text: val });
          onToast(tr('toastTextSent'));
        }
        if (withEnter || !val) {
          sendInput({ kind: 'key', key: 'Enter', code: 'Enter', pressed: true, modifiers: activeModsArray() });
          sendInput({ kind: 'key', key: 'Enter', code: 'Enter', pressed: false, modifiers: activeModsArray() });
        }
      };
      onClick('uuSendTextBtn', function () { sendSafeText(false); });
      onClick('uuSendTextEnterBtn', function () { sendSafeText(true); });
      if (byId('uuTextInput')) {
        byId('uuTextInput').addEventListener('keydown', function (e) {
          if (e.key === 'Enter') {
            e.preventDefault();
            sendSafeText(true);
          }
        });
      }

      document.querySelectorAll('#uuModRow .uu-key-chip').forEach(function (btn) {
        btn.addEventListener('click', function () {
          if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
          var mod = btn.getAttribute('data-mod');
          if (!mod) return;
          latchedMods[mod] = !latchedMods[mod];
          var domKeyMap = { ctrl: 'Control', alt: 'Alt', shift: 'Shift', meta: 'Meta' };
          sendInput({ kind: 'key', key: domKeyMap[mod] || mod, pressed: latchedMods[mod] });
          updateKeyDrawerUI();
        });
      });

      document.querySelectorAll('#uuComboRow .uu-key-chip').forEach(function (btn) {
        btn.addEventListener('click', function () {
          if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
          var cid = btn.getAttribute('data-combo-id');
          var mac = useMacShortcuts();
          var comboMap = {
            copy: mac ? 'Cmd+C' : 'Ctrl+C',
            paste: mac ? 'Cmd+V' : 'Ctrl+V',
            select_all: mac ? 'Cmd+A' : 'Ctrl+A',
            undo: mac ? 'Cmd+Z' : 'Ctrl+Z',
            spotlight: mac ? 'Cmd+Space' : 'Meta',
            alt_tab: 'Alt+Tab',
            ctrl_alt_del: 'Ctrl+Alt+Del'
          };
          var combo = comboMap[cid] || btn.textContent;
          if (combo === 'Meta') {
            sendInput({ kind: 'key', key: 'Meta', code: 'MetaLeft', pressed: true });
            sendInput({ kind: 'key', key: 'Meta', code: 'MetaLeft', pressed: false });
          } else {
            sendInput({ kind: 'combo', combo: combo });
          }
        });
      });

      document.querySelectorAll('#uuNavKeysRow .uu-key-chip').forEach(function (btn) {
        btn.addEventListener('click', function () {
          if (viewOnly) return onToast(tr('toastViewOnlyBlocked'));
          var k = btn.getAttribute('data-key');
          if (!k) return;
          var mods = activeModsArray();
          sendInput({ kind: 'key', key: k, code: k, pressed: true, modifiers: mods });
          sendInput({ kind: 'key', key: k, code: k, pressed: false, modifiers: mods });
        });
      });

      // File manager modal events
      onClick('uuFileCloseBtn', closeFileManager);
      onClick('uuFileUpBtn', function () {
        loadFileList(parentRemotePath(fileCurrentPath));
      });
      onClick('uuFileRefreshBtn', function () {
        loadFileList(fileCurrentPath);
      });
      onClick('uuFileGoBtn', function () {
        var inp = byId('uuFilePathInput');
        loadFileList(inp ? inp.value : fileCurrentPath);
      });
      if (byId('uuFilePathInput')) {
        byId('uuFilePathInput').addEventListener('keydown', function (e) {
          if (e.key === 'Enter') loadFileList(e.target.value);
        });
      }
      onClick('uuFileUploadBtn', function () {
        var inp = byId('uuFileUploadInput');
        if (inp) {
          inp.value = '';
          inp.click();
        }
      });
      if (byId('uuFileUploadInput')) {
        byId('uuFileUploadInput').addEventListener('change', function (e) {
          if (e.target && e.target.files && e.target.files.length) {
            uploadLocalFiles(e.target.files);
          }
        });
      }
      var fileModal = byId('uuFileModal');
      if (fileModal) {
        fileModal.addEventListener('click', function (e) {
          if (e.target === fileModal) closeFileManager();
        });
        fileModal.addEventListener('dragover', function (e) { e.preventDefault(); });
        fileModal.addEventListener('drop', function (e) {
          e.preventDefault();
          if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
            uploadLocalFiles(e.dataTransfer.files);
          }
        });
      }
      var confirmModal = byId('uuConfirmModal');
      if (confirmModal) {
        confirmModal.addEventListener('click', function (e) {
          if (e.target === confirmModal) {
            confirmActionPending = '';
            confirmModal.classList.remove('open');
          }
        });
      }
    }

    function setPeer(peer) {
      if (peer && peer.node_id && peer.node_id === target) {
        peerInfo = peer;
        if (active) {
          syncHUD();
          updateControlPanelUI();
          updateKeyDrawerUI();
        }
      }
    }

    function setLang(nextLang) {
      lang = (nextLang === 'en') ? 'en' : 'zh';
      applyTranslations();
    }

    function handleBack() {
      if (confirmActionPending) {
        confirmActionPending = '';
        if (byId('uuConfirmModal')) byId('uuConfirmModal').classList.remove('open');
        return true;
      }
      if (fileModalOpen) {
        closeFileManager();
        return true;
      }
      if (active) {
        if (ctrlOpen) {
          ctrlOpen = false;
          updateControlPanelUI();
          return true;
        }
        if (keyDrawerOpen) {
          keyDrawerOpen = false;
          updateKeyDrawerUI();
          applyViewportLayout();
          return true;
        }
        close();
        return true;
      }
      return false;
    }

    function getPredictiveBackTarget() {
      if (confirmActionPending) {
        var cm = byId('uuConfirmModal');
        return { kind: 'sheet', el: (cm && cm.querySelector('.sheet')) || cm, backdropEl: cm };
      }
      if (fileModalOpen) {
        var fm = byId('uuFileModal');
        return { kind: 'sheet', el: (fm && fm.querySelector('.sheet')) || fm, backdropEl: fm };
      }
      if (active) {
        if (ctrlOpen && byId('uuControlPanel')) {
          return { kind: 'panel', el: byId('uuControlPanel'), backdropEl: null };
        }
        if (keyDrawerOpen && byId('uuKeyDrawer')) {
          return { kind: 'sheet', el: byId('uuKeyDrawer'), backdropEl: null };
        }
        if (byId('uuDesktopOverlay')) {
          return { kind: 'overlay', el: byId('uuDesktopOverlay'), backdropEl: null };
        }
      }
      return null;
    }

    bindControlDOM();

    return {
      open: open,
      close: close,
      isOpen: function () { return active; },
      setPeer: setPeer,
      setLang: setLang,
      openFileManager: openFileManager,
      closeFileManager: closeFileManager,
      handleBack: handleBack,
      getPredictiveBackTarget: getPredictiveBackTarget,
      hotUpdateStream: hotUpdateStream,
      pullClipboard: pullClipboard,
      pushClipboard: pushClipboard,
      saveScreenshotPNG: saveScreenshotPNG,
      clearAnnotations: clearAnnotations
    };
  }

  var mod = { create: create };
  global.AetherDesktop = mod;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = mod;
  }
})(typeof window !== 'undefined' ? window : globalThis);
