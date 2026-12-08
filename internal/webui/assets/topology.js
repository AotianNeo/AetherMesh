(function (global) {
  'use strict';

  var TOPO_SELF_KEY = '__self__';

  function parseCssColorLum(str) {
    if (!str || str === 'transparent') return null;
    var m = str.match(/rgba?\(\s*([0-9.]+)[,\s]+([0-9.]+)[,\s]+([0-9.]+)(?:[,\s/]+([0-9.]+))?/i);
    if (!m) return null;
    var a = m[4] !== undefined ? parseFloat(m[4]) : 1;
    if (a <= 0.05) return null;
    var r = parseFloat(m[1]);
    var g = parseFloat(m[2]);
    var b = parseFloat(m[3]);
    return (0.299 * r + 0.587 * g + 0.114 * b) / 255;
  }

  function detectDarkTheme(canvas, explicitTheme) {
    if (explicitTheme === 'dark') return true;
    if (explicitTheme === 'light') return false;
    try {
      if (typeof document !== 'undefined') {
        var root = document.documentElement;
        if (root && root.dataset && (root.dataset.theme === 'dark' || root.dataset.theme === 'light')) {
          return root.dataset.theme === 'dark';
        }
      }
      if (typeof getComputedStyle === 'function' && canvas) {
        var el = canvas;
        while (el) {
          var bgLum = parseCssColorLum(getComputedStyle(el).backgroundColor);
          if (bgLum !== null) {
            return bgLum < 0.5;
          }
          el = el.parentElement;
        }
        var fgLum = parseCssColorLum(getComputedStyle(canvas).color);
        if (fgLum !== null) {
          return fgLum > 0.5;
        }
      }
    } catch (_) {}
    return true;
  }

  function roundRectPath(ctx, x, y, w, h, r) {
    var rad = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.arcTo(x + w, y, x + w, y + h, rad);
    ctx.arcTo(x + w, y + h, x, y + h, rad);
    ctx.arcTo(x, y + h, x, y, rad);
    ctx.arcTo(x, y, x + w, y, rad);
    ctx.closePath();
  }

  function drawPillBadge(ctx, cx, cy, text, fgColor, borderColor, bgColor) {
    if (!text) return;
    ctx.save();
    ctx.font = '600 10px -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif';
    var tw = ctx.measureText(text).width;
    var bw = tw + 12;
    var bh = 17;
    roundRectPath(ctx, cx - bw / 2, cy - bh / 2, bw, bh, 8.5);
    ctx.fillStyle = bgColor;
    ctx.fill();
    ctx.strokeStyle = borderColor;
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.fillStyle = fgColor;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, cx, cy + 0.5);
    ctx.restore();
  }

  function protocolStyle(peer, dark) {
    var tr = String((peer && peer.transport) || '').toLowerCase();
    var direct = Boolean(peer && peer.direct);
    var lan = Boolean(peer && peer.lan);
    if (tr === 'visiontcp') {
      return {
        color: dark ? '#00f782' : '#10b981',
        glowRgb: dark ? '0, 247, 130' : '16, 185, 129',
        label: lan ? 'VisionTCP · LAN' : 'VisionTCP',
        short: lan ? 'VTCP·LAN' : 'VTCP',
        tr: tr
      };
    }
    if (tr === 'tcp') {
      return {
        color: dark ? '#4da3ff' : '#3b82f6',
        glowRgb: dark ? '77, 163, 255' : '59, 130, 246',
        label: lan ? 'TCP · LAN' : 'Real TCP',
        short: lan ? 'TCP·LAN' : 'TCP',
        tr: tr
      };
    }
    if (tr === 'webrtc') {
      return {
        color: dark ? '#ffb020' : '#f59e0b',
        glowRgb: dark ? '255, 176, 32' : '245, 158, 11',
        label: lan ? 'WebRTC · LAN' : 'WebRTC',
        short: lan ? 'RTC·LAN' : 'RTC',
        tr: tr
      };
    }
    if (lan && direct) {
      return {
        color: dark ? '#38bdf8' : '#0ea5e9',
        glowRgb: '56, 189, 248',
        label: 'LAN 直连',
        short: 'LAN',
        tr: tr
      };
    }
    return {
      color: direct ? (dark ? '#94a3b8' : '#64748b') : (dark ? '#64748b' : '#94a3b8'),
      glowRgb: '148, 163, 184',
      label: tr ? tr.toUpperCase() : '中继',
      short: tr ? tr.toUpperCase() : '中继',
      tr: tr
    };
  }

  function extractSnapshot(rawState) {
    var st = rawState && typeof rawState === 'object' ? rawState : {};
    var lp = st.localPeer && typeof st.localPeer === 'object' ? st.localPeer : {};
    var vpn = st.vpn && typeof st.vpn === 'object' ? st.vpn : {};
    return {
      connected: Boolean(st.connected !== undefined ? st.connected : lp.connected),
      nodeId: st.nodeId || st.node_id || lp.node_id || st.displayName || st.display_name || '本机',
      virtualIp: st.virtualIp || st.virtual_ip || lp.virtual_ip || vpn.virtual_ip || '',
      visionTCPSupported: Boolean(
        st.visionTCPSupported !== undefined
          ? st.visionTCPSupported
          : (st.visiontcp_supported !== undefined ? st.visiontcp_supported : lp.visiontcp_supported)
      ),
      peers: Array.isArray(st.peers) ? st.peers : []
    };
  }

  function create(canvasEl, options) {
    if (!canvasEl) {
      throw new Error('AetherTopology.create requires a valid canvas element');
    }
    var opts = options || {};
    var onSelectPeer = typeof opts.onSelectPeer === 'function' ? opts.onSelectPeer : null;

    var state = extractSnapshot({});
    var selectedId = '';
    var hoverId = '';
    var customPos = new Map();
    var drawnItems = [];
    var drag = null;
    var rafId = 0;
    var lastAnimTs = 0;
    var canvasW = 0;
    var canvasH = 0;
    var destroyed = false;
    var resizeObserver = null;
    var resizeRafId = 0;

    function clampCoord(x, y, w, h) {
      var padX = Math.min(54, w * 0.14);
      var padY = Math.min(46, h * 0.14);
      return {
        x: Math.max(padX, Math.min(w - padX, x)),
        y: Math.max(padY, Math.min(h - padY, y))
      };
    }

    function syncSize() {
      if (destroyed) return false;
      var host = canvasEl.parentElement || canvasEl;
      var rect = host.getBoundingClientRect ? host.getBoundingClientRect() : { width: canvasEl.width, height: canvasEl.height };
      var cRect = canvasEl.getBoundingClientRect ? canvasEl.getBoundingClientRect() : rect;
      var w = Math.floor(cRect.width > 10 ? cRect.width : rect.width);
      var h = Math.floor(cRect.height > 10 ? cRect.height : rect.height);
      if (w < 20 || h < 20) return false;

      var dpr = Math.min((typeof global !== 'undefined' && global.devicePixelRatio) || 1, 2.5);
      var pw = Math.round(w * dpr);
      var ph = Math.round(h * dpr);
      if (canvasEl.width !== pw || canvasEl.height !== ph || canvasW !== w || canvasH !== h) {
        canvasEl.width = pw;
        canvasEl.height = ph;
        canvasW = w;
        canvasH = h;
      }
      return true;
    }

    function render(nowTs) {
      if (destroyed) return;
      if (!syncSize()) return;
      var ctx = canvasEl.getContext('2d');
      if (!ctx) return;

      var w = canvasW;
      var h = canvasH;
      var dpr = Math.min((typeof global !== 'undefined' && global.devicePixelRatio) || 1, 2.5);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      var dark = detectDarkTheme(canvasEl, opts.theme);
      var now = typeof nowTs === 'number' ? nowTs : ((typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now());
      var peers = state.peers;
      var selfId = state.nodeId;
      var selfVip = state.virtualIp || (state.connected ? '未开虚拟网卡' : '离线');

      var compact = Math.min(w, h) < 350 || w < 440;
      var selfR = compact ? 20 : 26;
      var directR = compact ? 15.5 : 21;
      var relayR = compact ? 14 : 18.5;

      var directPeers = peers.filter(function (p) { return Boolean(p && p.direct); });
      var relayPeers = peers.filter(function (p) { return p && !p.direct; });

      var padX = compact ? 54 : 84;
      var padTop = compact ? 56 : 68;
      var padBottom = compact ? 58 : 74;
      var clampNode = function (x, y) {
        return {
          x: Math.max(padX, Math.min(w - padX, x)),
          y: Math.max(padTop, Math.min(h - padBottom, y))
        };
      };

      var cx = w / 2;
      var cy = (padTop + (h - padBottom)) / 2;
      var availRx = Math.max(60, (w / 2) - padX);
      var availRy = Math.max(52, ((h - padBottom) - padTop) / 2);
      var hasRelay = relayPeers.length > 0;
      var innerRx = Math.max(compact ? 82 : 128, availRx * (hasRelay ? 0.56 : 0.72));
      var innerRy = Math.max(compact ? 68 : 96, availRy * (hasRelay ? 0.56 : 0.72));
      var outerRx = Math.min(availRx, Math.max(innerRx + (compact ? 58 : 96), availRx * 0.92));
      var outerRy = Math.min(availRy, Math.max(innerRy + (compact ? 54 : 86), availRy * 0.92));

      var posByKey = new Map();
      var angByKey = new Map();
      var nextItems = [];

      var selfPos = { x: cx, y: cy };
      if (customPos.has(TOPO_SELF_KEY)) {
        var cpSelf = customPos.get(TOPO_SELF_KEY);
        selfPos = clampNode(cpSelf.nx * w, cpSelf.ny * h);
      }
      posByKey.set(TOPO_SELF_KEY, selfPos);
      if (selfId) posByKey.set(selfId, selfPos);
      nextItems.push({
        id: TOPO_SELF_KEY,
        self: true,
        x: selfPos.x,
        y: selfPos.y,
        r: selfR,
        label: selfId,
        vip: selfVip
      });

      // Diagonal base angle for 4 peers (or even counts) gives much cleaner horizontal label room
      var directBaseAng = (directPeers.length === 4)
        ? (-Math.PI * 0.76)
        : ((directPeers.length % 2 === 0 && compact) ? (-Math.PI * 0.75) : (-Math.PI / 2));
      directPeers.forEach(function (p, idx) {
        var ang = directBaseAng + (idx * 2 * Math.PI) / Math.max(1, directPeers.length);
        var pt = clampNode(cx + Math.cos(ang) * innerRx, cy + Math.sin(ang) * innerRy);
        if (customPos.has(p.node_id)) {
          var cp = customPos.get(p.node_id);
          pt = clampNode(cp.nx * w, cp.ny * h);
        }
        posByKey.set(p.node_id, pt);
        angByKey.set(p.node_id, Math.atan2(pt.y - selfPos.y, pt.x - selfPos.x));
        nextItems.push({
          id: p.node_id,
          self: false,
          x: pt.x,
          y: pt.y,
          r: directR,
          label: p.node_id,
          vip: p.virtual_ip || '',
          peer: p
        });
      });

      // Build BFS tree from direct peers outward to multi-hop relay peers
      var peerIdSet = new Set();
      peers.forEach(function (p) {
        if (p && p.node_id) peerIdSet.add(p.node_id);
      });
      var normId = function (id) {
        return (!id || id === selfId) ? TOPO_SELF_KEY : id;
      };

      var relayParentMap = new Map();
      var childrenByParent = new Map();

      relayPeers.forEach(function (p) {
        var parentId = '';
        var chain = Array.isArray(p.route) ? p.route : [];
        if (chain.length >= 2) {
          var cand = chain[chain.length - 2];
          if (cand && cand !== p.node_id && (cand === selfId || peerIdSet.has(cand))) {
            parentId = normId(cand);
          }
        }
        if (!parentId && p.next_hop && p.next_hop !== p.node_id && peerIdSet.has(p.next_hop)) {
          parentId = normId(p.next_hop);
        }
        if (!parentId) {
          for (var i = 0; i < chain.length; i++) {
            var hop = chain[i];
            if (hop && hop !== selfId && hop !== p.node_id && angByKey.has(hop)) {
              parentId = hop;
              break;
            }
          }
        }
        if (!parentId) {
          parentId = TOPO_SELF_KEY;
        }
        relayParentMap.set(p.node_id, parentId);
        if (!childrenByParent.has(parentId)) childrenByParent.set(parentId, []);
        childrenByParent.get(parentId).push(p);
      });

      var unplaced = new Set(relayPeers.map(function (p) { return p.node_id; }));
      var bfsQueue = directPeers.map(function (p) { return { id: p.node_id, depth: 1 }; });
      var maxSector = Math.min(Math.PI * 0.72, (2 * Math.PI) / Math.max(2, directPeers.length) * 0.85);

      function placeRelayNode(p, ang, depth) {
        var parentId = relayParentMap.get(p.node_id);
        var pPos = parentId ? posByKey.get(parentId) : null;
        var radX = outerRx;
        var radY = outerRy;
        var pt;
        if (pPos && parentId !== TOPO_SELF_KEY) {
          // Fan outward from parent with guaranteed separation so relay child never sits on parent's label
          var hopDistX = compact ? 92 : 148;
          var hopDistY = compact ? 76 : 96;
          var outAng = ang;
          // If pointing almost straight down, deflect sideways to clear parent's bottom text labels
          if (Math.sin(outAng) > 0.75 && Math.abs(Math.cos(outAng)) < 0.45) {
            outAng = pPos.x >= cx ? (outAng - 0.52) : (outAng + 0.52);
          }
          pt = clampNode(pPos.x + Math.cos(outAng) * hopDistX, pPos.y + Math.sin(outAng) * hopDistY);
        } else {
          pt = clampNode(cx + Math.cos(ang) * radX, cy + Math.sin(ang) * radY);
        }
        if (customPos.has(p.node_id)) {
          var cp = customPos.get(p.node_id);
          pt = clampNode(cp.nx * w, cp.ny * h);
        }
        posByKey.set(p.node_id, pt);
        angByKey.set(p.node_id, Math.atan2(pt.y - selfPos.y, pt.x - selfPos.x));
        nextItems.push({
          id: p.node_id,
          self: false,
          x: pt.x,
          y: pt.y,
          r: relayR,
          label: p.node_id,
          vip: p.virtual_ip || '',
          peer: p
        });
        unplaced.delete(p.node_id);
      }

      function expandChildren(parentId, depth, singleOffset) {
        var kids = (childrenByParent.get(parentId) || []).filter(function (k) {
          return unplaced.has(k.node_id);
        });
        if (kids.length === 0) return;
        var baseAng = angByKey.has(parentId) ? angByKey.get(parentId) : (-Math.PI * 0.25);
        var step = kids.length > 1 ? Math.min(0.44, maxSector / (kids.length - 1)) : 0;
        kids.forEach(function (k, idx) {
          var delta = kids.length === 1 ? (singleOffset || 0) : (idx - (kids.length - 1) / 2) * step;
          var hopDepth = Math.max(depth, Number(k.hops || 2));
          placeRelayNode(k, baseAng + delta, hopDepth);
          bfsQueue.push({ id: k.node_id, depth: hopDepth + 1 });
        });
      }

      while (bfsQueue.length > 0) {
        var cur = bfsQueue.shift();
        expandChildren(cur.id, cur.depth + 1, 0);
      }

      // Place any remaining multi-hop peers whose upstream was self or unresolved
      var remaining = relayPeers.filter(function (p) { return unplaced.has(p.node_id); });
      if (remaining.length > 0) {
        var usedAngles = [];
        angByKey.forEach(function (a) { usedAngles.push(a); });

        var pickOpenAngle = function (idx) {
          var bestAng = -Math.PI * 0.25 + (idx * 2 * Math.PI) / Math.max(1, remaining.length);
          var bestDist = -1;
          for (var s = 0; s < 24; s++) {
            var cand = -Math.PI + (s * 2 * Math.PI) / 24;
            var minD = Math.PI;
            for (var u = 0; u < usedAngles.length; u++) {
              var d = Math.abs(cand - usedAngles[u]) % (2 * Math.PI);
              if (d > Math.PI) d = 2 * Math.PI - d;
              if (d < minD) minD = d;
            }
            if (minD > bestDist) {
              bestDist = minD;
              bestAng = cand;
            }
          }
          usedAngles.push(bestAng);
          return bestAng;
        };

        remaining.forEach(function (p, idx) {
          if (!unplaced.has(p.node_id)) return;
          var ang = pickOpenAngle(idx);
          placeRelayNode(p, ang, Math.max(2, Number(p.hops || 2)));
          bfsQueue.push({ id: p.node_id, depth: 3 });
          while (bfsQueue.length > 0) {
            var sub = bfsQueue.shift();
            expandChildren(sub.id, sub.depth, 0.38);
          }
        });
      }

      // Deterministic bounding-box separation pass so circles + 2-line labels never overlap
      var minSepX = compact ? 96 : 138;
      var minSepY = compact ? 74 : 96;
      for (var iter = 0; iter < 18; iter++) {
        var moved = false;
        for (var a = 0; a < nextItems.length; a++) {
          for (var b = a + 1; b < nextItems.length; b++) {
            var ia = nextItems[a];
            var ib = nextItems[b];
            var dx = ib.x - ia.x;
            var dy = ib.y - ia.y;
            var ovX = minSepX - Math.abs(dx);
            var ovY = minSepY - Math.abs(dy);
            if (ovX > 0 && ovY > 0) {
              moved = true;
              var fixedA = ia.self || customPos.has(ia.id);
              var fixedB = ib.self || customPos.has(ib.id);
              if (fixedA && fixedB) continue;
              var pushX = 0;
              var pushY = 0;
              if (ovX < ovY) {
                var sx = dx === 0 ? (b % 2 === 0 ? 1 : -1) : (dx > 0 ? 1 : -1);
                pushX = sx * (ovX * 0.55 + 1);
              } else {
                var sy = dy === 0 ? (b % 2 === 0 ? 1 : -1) : (dy > 0 ? 1 : -1);
                pushY = sy * (ovY * 0.55 + 1);
              }
              if (!fixedA && !fixedB) {
                var na = clampNode(ia.x - pushX * 0.5, ia.y - pushY * 0.5);
                var nb = clampNode(ib.x + pushX * 0.5, ib.y + pushY * 0.5);
                ia.x = na.x; ia.y = na.y;
                ib.x = nb.x; ib.y = nb.y;
              } else if (!fixedB) {
                var nb2 = clampNode(ib.x + pushX, ib.y + pushY);
                ib.x = nb2.x; ib.y = nb2.y;
              } else if (!fixedA) {
                var na2 = clampNode(ia.x - pushX, ia.y - pushY);
                ia.x = na2.x; ia.y = na2.y;
              }
            }
          }
        }
        if (!moved) break;
      }
      nextItems.forEach(function (it) {
        posByKey.set(it.id, { x: it.x, y: it.y });
        if (it.self && selfId) posByKey.set(selfId, { x: it.x, y: it.y });
      });

      drawnItems = nextItems;

      // Solid-only edge rendering (continuous strokes only)
      var canonicalKey = function (a, b) {
        return a < b ? (a + '\0' + b) : (b + '\0' + a);
      };
      var edgeSeen = new Set();
      directPeers.forEach(function (p) {
        edgeSeen.add(canonicalKey(TOPO_SELF_KEY, p.node_id));
      });

      var pillBg = dark ? 'rgba(15, 23, 42, 0.92)' : 'rgba(255, 255, 255, 0.95)';
      var relayStroke = dark ? 'rgba(148, 163, 184, 0.72)' : '#94a3b8';
      var relayStrokeSel = dark ? '#cbd5e1' : '#475569';
      var relayLabelFg = dark ? '#cbd5e1' : '#475569';
      var relayLabelBorder = dark ? 'rgba(148, 163, 184, 0.45)' : '#cbd5e1';

      function drawRelaySolidEdge(aPos, bPos, isSel, hopLabel) {
        ctx.save();
        ctx.beginPath();
        ctx.strokeStyle = isSel ? relayStrokeSel : relayStroke;
        ctx.lineWidth = isSel ? 2.4 : 1.7;
        ctx.lineCap = 'round';
        ctx.moveTo(aPos.x, aPos.y);
        ctx.lineTo(bPos.x, bPos.y);
        ctx.stroke();
        ctx.restore();

        var dist = Math.hypot(bPos.x - aPos.x, bPos.y - aPos.y);
        if (dist >= (compact ? 64 : 74) && hopLabel) {
          drawPillBadge(
            ctx,
            (aPos.x + bPos.x) / 2,
            (aPos.y + bPos.y) / 2,
            hopLabel,
            relayLabelFg,
            isSel ? relayStrokeSel : relayLabelBorder,
            pillBg
          );
        }
      }

      // 1. Multi-hop solid tree edges
      relayPeers.forEach(function (p) {
        var isSel = selectedId === p.node_id || hoverId === p.node_id;
        var chain = Array.isArray(p.route) && p.route.length >= 2 ? p.route : [];
        var drew = false;

        for (var i = 0; i < chain.length - 1; i++) {
          var aId = normId(chain[i]);
          var bId = normId(chain[i + 1]);
          if (!aId || !bId || aId === bId) continue;
          var aPos = posByKey.get(aId);
          var bPos = posByKey.get(bId);
          if (!aPos || !bPos) continue;
          var k = canonicalKey(aId, bId);
          if ((aId === TOPO_SELF_KEY || bId === TOPO_SELF_KEY) && edgeSeen.has(k)) {
            continue;
          }
          if (!edgeSeen.has(k) || isSel) {
            edgeSeen.add(k);
            drew = true;
            var hopLbl = (bId === p.node_id && p.hops > 0) ? (p.hops + '跳中继') : '中继';
            drawRelaySolidEdge(aPos, bPos, isSel, hopLbl);
          }
        }

        if (!drew) {
          var viaId = relayParentMap.get(p.node_id) || TOPO_SELF_KEY;
          var fromPos = posByKey.get(viaId);
          var toPos = posByKey.get(p.node_id);
          if (fromPos && toPos) {
            var fk = canonicalKey(viaId, p.node_id);
            if (!edgeSeen.has(fk) || isSel) {
              edgeSeen.add(fk);
              var fallbackLbl = p.hops > 0 ? (p.hops + '跳中继') : '等待直连';
              drawRelaySolidEdge(fromPos, toPos, isSel, fallbackLbl);
            }
          }
        }
      });

      // 2. Direct solid edges from center self
      directPeers.forEach(function (p, idx) {
        var pt = posByKey.get(p.node_id);
        if (!pt) return;
        var st = protocolStyle(p, dark);
        var isSel = selectedId === p.node_id || hoverId === p.node_id;

        ctx.save();
        ctx.beginPath();
        ctx.strokeStyle = st.color;
        ctx.lineWidth = (st.tr === 'visiontcp' ? 2.6 : 2.1) + (isSel ? 0.9 : 0);
        ctx.lineCap = 'round';
        ctx.moveTo(selfPos.x, selfPos.y);
        ctx.lineTo(pt.x, pt.y);
        ctx.stroke();
        ctx.restore();

        if (st.tr === 'visiontcp' && opts.animate !== false) {
          var dx = pt.x - selfPos.x;
          var dy = pt.y - selfPos.y;
          for (var k = 0; k < 2; k++) {
            var phase = ((now / 1850) + idx * 0.23 + k * 0.5) % 1;
            var fx = selfPos.x + dx * phase;
            var fy = selfPos.y + dy * phase;
            ctx.save();
            ctx.beginPath();
            ctx.arc(fx, fy, compact ? 5.2 : 6.4, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(' + st.glowRgb + ', 0.26)';
            ctx.fill();
            ctx.beginPath();
            ctx.arc(fx, fy, compact ? 2.4 : 3.0, 0, Math.PI * 2);
            ctx.fillStyle = st.color;
            ctx.fill();
            ctx.beginPath();
            ctx.arc(fx, fy, 1.2, 0, Math.PI * 2);
            ctx.fillStyle = '#ffffff';
            ctx.fill();
            ctx.restore();
          }
        }

        var dist = Math.hypot(pt.x - selfPos.x, pt.y - selfPos.y);
        var clearGap = dist - selfR - directR;
        if (clearGap >= (compact ? 52 : 62)) {
          var badgeText = clearGap >= 115 ? st.label : st.short;
          var midT = 0.52;
          drawPillBadge(
            ctx,
            selfPos.x + (pt.x - selfPos.x) * midT,
            selfPos.y + (pt.y - selfPos.y) * midT,
            badgeText,
            st.color,
            st.color,
            pillBg
          );
        }
      });

      // 3. Device circles and labels
      var namePillBg = dark ? 'rgba(15, 23, 42, 0.86)' : 'rgba(255, 255, 255, 0.90)';
      var subPillBg = dark ? 'rgba(24, 28, 38, 0.90)' : 'rgba(248, 250, 252, 0.92)';
      var nameColor = dark ? '#f1f5f9' : '#0f172a';
      var vipColor = dark ? '#60a5fa' : '#2563eb';
      var subMutedColor = dark ? '#94a3b8' : '#64748b';

      nextItems.forEach(function (item) {
        var isSel = selectedId === item.id;
        var isHover = hoverId === item.id;

        ctx.save();
        if (item.self) {
          var pulse = 0.5 + 0.5 * Math.sin(now / 700);
          var glowRgb = state.connected
            ? (state.visionTCPSupported ? (dark ? '0, 247, 130' : '16, 185, 129') : (dark ? '77, 163, 255' : '37, 99, 235'))
            : '148, 163, 184';
          var strokeCol = state.connected
            ? (state.visionTCPSupported ? (dark ? '#00f782' : '#10b981') : (dark ? '#4da3ff' : '#2563eb'))
            : '#94a3b8';

          var glowR = item.r + 8 + pulse * 5;
          var grad = ctx.createRadialGradient(item.x, item.y, item.r * 0.6, item.x, item.y, glowR);
          grad.addColorStop(0, 'rgba(' + glowRgb + ', ' + (0.24 + 0.08 * pulse).toFixed(3) + ')');
          grad.addColorStop(1, 'rgba(' + glowRgb + ', 0)');
          ctx.beginPath();
          ctx.arc(item.x, item.y, glowR, 0, Math.PI * 2);
          ctx.fillStyle = grad;
          ctx.fill();

          if (isSel || isHover) {
            ctx.beginPath();
            ctx.arc(item.x, item.y, item.r + 5, 0, Math.PI * 2);
            ctx.strokeStyle = 'rgba(' + glowRgb + ', 0.65)';
            ctx.lineWidth = 2;
            ctx.stroke();
          }

          var bgGrad = ctx.createLinearGradient(item.x - item.r, item.y - item.r, item.x + item.r, item.y + item.r);
          if (dark) {
            if (state.connected && state.visionTCPSupported) {
              bgGrad.addColorStop(0, '#0f2e22');
              bgGrad.addColorStop(1, '#081b14');
            } else if (state.connected) {
              bgGrad.addColorStop(0, '#132844');
              bgGrad.addColorStop(1, '#0c192c');
            } else {
              bgGrad.addColorStop(0, '#1e2430');
              bgGrad.addColorStop(1, '#12161f');
            }
          } else {
            if (state.connected && state.visionTCPSupported) {
              bgGrad.addColorStop(0, '#ecfdf5');
              bgGrad.addColorStop(1, '#d1fae5');
            } else if (state.connected) {
              bgGrad.addColorStop(0, '#eff6ff');
              bgGrad.addColorStop(1, '#dbeafe');
            } else {
              bgGrad.addColorStop(0, '#f8fafc');
              bgGrad.addColorStop(1, '#e2e8f0');
            }
          }

          ctx.beginPath();
          ctx.arc(item.x, item.y, item.r, 0, Math.PI * 2);
          ctx.fillStyle = bgGrad;
          ctx.fill();
          ctx.strokeStyle = strokeCol;
          ctx.lineWidth = 2.5;
          ctx.stroke();

          var isEn = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang === 'en');
          ctx.fillStyle = strokeCol;
          ctx.font = '700 ' + (compact ? '10.5px' : '11.5px') + ' -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(isEn ? 'Self' : '本机', item.x, item.y + 0.5);
        } else {
          var p = item.peer;
          var pst = protocolStyle(p, dark);
          var borderCol = p.direct ? pst.color : (p.hops > 0 ? (dark ? '#ffb020' : '#f59e0b') : '#94a3b8');

          if (isSel || isHover) {
            ctx.beginPath();
            ctx.arc(item.x, item.y, item.r + 5, 0, Math.PI * 2);
            ctx.strokeStyle = isSel ? (dark ? '#00f782' : '#2563eb') : 'rgba(' + pst.glowRgb + ', 0.45)';
            ctx.lineWidth = isSel ? 2.3 : 1.6;
            ctx.stroke();
          }

          ctx.shadowColor = dark ? 'rgba(0, 0, 0, 0.35)' : (isHover || isSel ? 'rgba(15, 23, 42, 0.14)' : 'rgba(15, 23, 42, 0.08)');
          ctx.shadowBlur = isHover || isSel ? 12 : 6;
          ctx.shadowOffsetY = 2;

          ctx.beginPath();
          ctx.arc(item.x, item.y, item.r, 0, Math.PI * 2);
          ctx.fillStyle = dark ? (isSel ? '#1f293d' : '#181c26') : (isSel ? '#f8fbff' : '#ffffff');
          ctx.fill();
          ctx.shadowColor = 'transparent';
          ctx.strokeStyle = borderCol;
          ctx.lineWidth = isSel ? 2.5 : 2.0;
          ctx.stroke();

          var dotX = item.x + item.r * 0.72;
          var dotY = item.y - item.r * 0.72;
          ctx.beginPath();
          ctx.arc(dotX, dotY, compact ? 3.8 : 4.5, 0, Math.PI * 2);
          ctx.fillStyle = p.direct ? (dark ? '#00f782' : '#10b981') : (p.hops > 0 ? (dark ? '#ffb020' : '#f59e0b') : '#94a3b8');
          ctx.fill();
          ctx.strokeStyle = dark ? '#101115' : '#ffffff';
          ctx.lineWidth = 1.5;
          ctx.stroke();

          var monoText = (item.label || '?').slice(0, 2).toUpperCase();
          ctx.fillStyle = nameColor;
          ctx.font = '700 ' + (compact ? '10.5px' : '11.5px') + ' -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(monoText, item.x, item.y + 0.5);
        }

        var maxLen = compact ? 15 : 20;
        var nameStr = item.label.length > maxLen ? item.label.slice(0, maxLen - 1) + '…' : item.label;
        var subStr = item.self
          ? item.vip
          : (item.vip || ((item.peer.os || '') + (item.peer.arch ? '/' + item.peer.arch : '')));

        ctx.font = (item.self ? '700 ' : '600 ') + (compact ? '10.5px' : '11.5px') + ' -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif';
        var nameW = ctx.measureText(nameStr).width;
        var placeAbove = !item.self && (
          (item.y < selfPos.y - 18) ||
          (item.y + item.r + (subStr ? 34 : 20) > h)
        );
        var hasSub = Boolean(subStr && (!compact || item.self || isSel));
        var ly = placeAbove ? (item.y - item.r - (hasSub ? 26 : 13)) : (item.y + item.r + 13);

        roundRectPath(ctx, item.x - nameW / 2 - 5, ly - 8, nameW + 10, 16, 6);
        ctx.fillStyle = namePillBg;
        ctx.fill();
        ctx.fillStyle = nameColor;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(nameStr, item.x, ly);

        if (subStr && (!compact || item.self || isSel)) {
          ctx.font = '500 10px "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace';
          var subW = ctx.measureText(subStr).width;
          var sy = ly + 14;
          roundRectPath(ctx, item.x - subW / 2 - 4, sy - 7, subW + 8, 14, 5);
          ctx.fillStyle = subPillBg;
          ctx.fill();
          ctx.fillStyle = item.vip ? vipColor : subMutedColor;
          ctx.fillText(subStr, item.x, sy);
        }
        ctx.restore();
      });

      if (peers.length === 0) {
        ctx.save();
        ctx.font = '500 12px -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif';
        ctx.fillStyle = subMutedColor;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(
          state.connected ? '当前暂无其他在线对端，等待同密钥设备上线...' : '尚未连接加密网络，连接后自动绘制实时拓扑',
          w / 2,
          Math.min(h - 24, cy + selfR + 54)
        );
        ctx.restore();
      }
    }

    function isCanvasVisible() {
      if (typeof document !== 'undefined') {
        if (document.hidden) return false;
        if (typeof canvasEl.closest === 'function') {
          var hiddenView = canvasEl.closest('.view:not(.active)');
          if (hiddenView) return false;
        }
      }
      return true;
    }

    function needsLoop() {
      if (destroyed || opts.animate === false) return false;
      if (!isCanvasVisible()) return false;
      if (state.connected) return true;
      return state.peers.some(function (p) {
        return p && p.direct && String(p.transport || '').toLowerCase() === 'visiontcp';
      });
    }

    function ensureLoop() {
      if (destroyed) return;
      if (!needsLoop()) {
        if (rafId) {
          cancelAnimationFrame(rafId);
          rafId = 0;
        }
        if (isCanvasVisible()) render();
        return;
      }
      if (rafId || typeof requestAnimationFrame !== 'function') {
        render();
        return;
      }
      lastAnimTs = 0;
      var tick = function (ts) {
        if (destroyed || !needsLoop()) {
          rafId = 0;
          return;
        }
        // Throttle idle topology animation to ~15 FPS to keep mobile WebView GPU/CPU cool.
        if (!lastAnimTs || ts - lastAnimTs >= 66) {
          lastAnimTs = ts;
          render(ts);
        }
        rafId = requestAnimationFrame(tick);
      };
      rafId = requestAnimationFrame(tick);
    }

    function hitTest(x, y, extraRadius) {
      var pad = extraRadius || 7;
      for (var i = drawnItems.length - 1; i >= 0; i--) {
        var item = drawnItems[i];
        if (Math.hypot(x - item.x, y - item.y) <= item.r + pad) {
          return item;
        }
      }
      return null;
    }

    function localPoint(ev) {
      var r = canvasEl.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    }

    function onPointerDown(ev) {
      if (destroyed) return;
      if (ev.button !== undefined && ev.button !== 0) return;
      var pt = localPoint(ev);
      var isTouch = ev.pointerType === 'touch';
      var hit = hitTest(pt.x, pt.y, isTouch ? 12 : 7);
      if (!hit) return;
      drag = {
        id: hit.id,
        pointerId: ev.pointerId,
        startX: pt.x,
        startY: pt.y,
        offX: hit.x - pt.x,
        offY: hit.y - pt.y,
        moved: false,
        isTouch: isTouch,
        item: hit
      };
      canvasEl.style.cursor = 'grabbing';
    }

    function onPointerMove(ev) {
      if (destroyed) return;
      var pt = localPoint(ev);
      if (drag && (drag.pointerId === undefined || ev.pointerId === drag.pointerId)) {
        var thresh = drag.isTouch ? 8 : 4;
        if (!drag.moved && Math.hypot(pt.x - drag.startX, pt.y - drag.startY) > thresh) {
          drag.moved = true;
          if (typeof canvasEl.setPointerCapture === 'function' && drag.pointerId !== undefined) {
            try { canvasEl.setPointerCapture(drag.pointerId); } catch (_) {}
          }
        }
        if (drag.moved && canvasW > 0 && canvasH > 0) {
          var clamped = clampCoord(pt.x + drag.offX, pt.y + drag.offY, canvasW, canvasH);
          customPos.set(drag.id, { nx: clamped.x / canvasW, ny: clamped.y / canvasH });
          render();
        }
        canvasEl.style.cursor = 'grabbing';
        return;
      }
      var hit = hitTest(pt.x, pt.y, 7);
      var nextHover = hit ? hit.id : '';
      if (nextHover !== hoverId) {
        hoverId = nextHover;
        render();
      }
      canvasEl.style.cursor = hit ? 'grab' : 'default';
    }

    function finishPointer(ev) {
      if (!drag || destroyed) return;
      var cur = drag;
      drag = null;
      if (typeof canvasEl.releasePointerCapture === 'function' && cur.pointerId !== undefined) {
        try { canvasEl.releasePointerCapture(cur.pointerId); } catch (_) {}
      }
      if (!cur.moved) {
        selectedId = cur.id;
        render();
        if (onSelectPeer) {
          var payload = cur.item.self
            ? { node_id: state.nodeId, self: true, virtual_ip: state.virtualIp }
            : cur.item.peer;
          onSelectPeer(payload, cur.id);
        }
      }
      if (ev && ev.clientX !== undefined) {
        var pt = localPoint(ev);
        var hit = hitTest(pt.x, pt.y, 7);
        canvasEl.style.cursor = hit ? 'grab' : 'default';
      } else {
        canvasEl.style.cursor = 'default';
      }
    }

    function onPointerLeave() {
      hoverId = '';
      finishPointer(null);
      render();
    }

    function scheduleResize() {
      if (destroyed || resizeRafId) return;
      if (typeof global.requestAnimationFrame === 'function') {
        resizeRafId = global.requestAnimationFrame(function (ts) {
          resizeRafId = 0;
          if (!destroyed && syncSize()) render(ts);
        });
      } else if (syncSize()) {
        render();
      }
    }

    function onWindowResize() {
      scheduleResize();
    }

    function onVisibilityChange() {
      ensureLoop();
    }

    canvasEl.addEventListener('pointerdown', onPointerDown);
    canvasEl.addEventListener('pointermove', onPointerMove);
    canvasEl.addEventListener('pointerup', finishPointer);
    canvasEl.addEventListener('pointercancel', finishPointer);
    canvasEl.addEventListener('pointerleave', onPointerLeave);
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', onWindowResize, { passive: true });
    }
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(function () {
        if (!destroyed) scheduleResize();
      });
      resizeObserver.observe(canvasEl.parentElement || canvasEl);
    }

    function update(nextState) {
      if (destroyed) return;
      state = extractSnapshot(nextState);
      if (selectedId && selectedId !== TOPO_SELF_KEY) {
        var stillExists = state.peers.some(function (p) { return p && p.node_id === selectedId; });
        if (!stillExists) {
          selectedId = '';
        }
      }
      ensureLoop();
    }

    function resize() {
      if (destroyed) return;
      if (syncSize()) render();
    }

    function selectNode(id) {
      if (destroyed) return;
      if (!id) {
        selectedId = '';
      } else if (id === TOPO_SELF_KEY || id === state.nodeId) {
        selectedId = TOPO_SELF_KEY;
      } else {
        selectedId = String(id);
      }
      render();
    }

    function resetLayout() {
      if (destroyed) return;
      customPos.clear();
      render();
    }

    function destroy() {
      if (destroyed) return;
      destroyed = true;
      if (rafId && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      if (resizeRafId && typeof global.cancelAnimationFrame === 'function') {
        global.cancelAnimationFrame(resizeRafId);
        resizeRafId = 0;
      }
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      canvasEl.removeEventListener('pointerdown', onPointerDown);
      canvasEl.removeEventListener('pointermove', onPointerMove);
      canvasEl.removeEventListener('pointerup', finishPointer);
      canvasEl.removeEventListener('pointercancel', finishPointer);
      canvasEl.removeEventListener('pointerleave', onPointerLeave);
      if (typeof global.removeEventListener === 'function') {
        global.removeEventListener('resize', onWindowResize);
      }
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      drawnItems = [];
      customPos.clear();
    }

    ensureLoop();

    return {
      update: update,
      resize: resize,
      selectNode: selectNode,
      resetLayout: resetLayout,
      destroy: destroy
    };
  }

  var mod = {
    create: create
  };

  global.AetherTopology = mod;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = mod;
  }
})(typeof window !== 'undefined' ? window : globalThis);
