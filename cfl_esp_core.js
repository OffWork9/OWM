'use strict';

/*
 * cfl_esp_core.js — CrossFire Legends 1.0.21.112 (com.vnggames.cfl.crossfirelegends), arm64, Frida.
 * Exact 1:1 port of OWMGLSurfaceView_CFL/jni/Features/DrawEsp.h + Hooks.h using verified RVAs & offsets
 * from dump_cfl_1.0.21.100.cs + libil2cpp.so disassembly:
 *
 *   GamePlay.get_Game()               0x076ACE48 [PLAIN] -> BaseGame*
 *   GamePlay.get_LocalPawn()          0x076AD384 [PLAIN] -> Pawn*
 *   BaseGame + 0x70                   m_AllPlayerPawns   -> List<Pawn*>* (size@+0x18, items@+0x10 -> data@+0x20)
 *   Pawn + 0x3F8                      m_IsAlive (u8)
 *   Pawn + 0x418                      m_PlayerInfo (PlayerInfo*)
 *   Pawn + 0x18 / Component.get_tf    Transform* -> Transform.get_position (0x08FA1E90 [PLAIN])
 *   PlayerInfo + 0x70                 m_NickName (System.String*)
 *   PlayerInfo + 0x128                m_Camp (int32)
 *   PlayerInfo.get_Health()           0x06871C34 [PLAIN] -> float
 *   PlayerInfo + 0x148                m_MaxHealth (int32)
 *   PlayerInfo + 0x89..0x8D, 0x90     IsBot flags (exact OWMGLSurfaceView_CFL)
 *   Camera.get_main()                 0x092A48D0 -> Camera.WorldToScreenPoint() 0x092A4224
 *   Screen.get_width/height()         0x093F41E0 / 0x093F423C
 *
 * Driven by a SINGLE lightweight PLAIN hook (WNEngine.PlayerCamera.LateUpdate @ 0x068596E0) -> ZERO lag!
 */

(function () {
  const MODULE_NAME = 'libil2cpp.so';

  const R = {
    // PLAIN (always unencrypted)
    getGame:       0x076ACE48, // WNEngine.GamePlay.get_Game()
    getGameCallee: 0x05EB3B60, // XOR-74 callee of get_Game (checked before calling)
    getLocalPawn:  0x076AD384, // WNEngine.GamePlay.get_LocalPawn()
    pawnTick:      0x0455A1BC, // WNEngine.Pawn.Tick() [PLAIN]
    headBoneTf:    0x0456CA44, // WNEngine.Pawn.get_HeadBoneTransform() [PLAIN]
    infoHealth:    0x06871C34, // WNEngine.PlayerInfo.get_Health()
    compTf:        0x092AF4A4, // UnityEngine.Component.get_transform()
    tfPosInternal: 0x08FA1EC0, // UnityEngine.Transform.INTERNAL_get_position(tf, out_v3*) [PLAIN, 2 ptrs, no HFA]
    worldCamFn:    0x06857B98, // WNEngine.PlayerCamera.GetWorldCamera()
    curCam:        0x06857450, // WNEngine.PlayerCamera.get_CurCamera()
    camLateUpdate: 0x068596E0, // WNEngine.PlayerCamera.LateUpdate()
    camSetFov:     0x092A0FCC, // UnityEngine.Camera.set_fieldOfView()

    // Decrypted in RAM by libil2cpp.so runtime loader (checked dynamically before calling)
    camMain:       0x092A48D0, // UnityEngine.Camera.get_main()
    camW2SInt:     0x092A4264, // UnityEngine.Camera.INTERNAL_CALL_WorldToScreenPoint(cam, cam, in_v3*, out_v3*) [4 ptrs, no HFA]
    screenW:       0x093F41E0, // UnityEngine.Screen.get_width()
    screenH:       0x093F423C, // UnityEngine.Screen.get_height()
    pawnPos:       0x04552FB8, // WNEngine.Pawn.get_Position()
    pawnHeadPos:   0x04554328  // WNEngine.Pawn.get_PlayerHeadPosition()
  };

  const OFF = {
    cachedPtr:     0x10,
    baseAllPawns:  0x70,   // BaseGame.m_AllPlayerPawns (verified from BaseGame.get_AllPawns @ 0x7D29E80)
    listItems:     0x10,
    listSize:      0x18,
    arrMaxLen:     0x18,
    arrData:       0x20,
    pawnTf:        0x18,   // Actor.m_CachedTransform (verified from 0x08913BC8: ldr x20, [x19, #0x18])
    pawnUpperTf:   0x190,  // Pawn.m_CachedUpperBodyTransform (verified from 0x045528F4: ldr x0, [x0, #0x190])
    pawnCamSockTf: 0x1A0,  // Pawn.m_WorldCameraSocketTransform (verified from 0x045528FC: ldr x0, [x0, #0x1A0])
    pawnAlive:     0x3F8,
    pawnInfo:      0x418,
    infoNick:      0x70,
    infoCamp:      0x128,
    infoHp:        0x144,  // PlayerInfo.m_Health (float, verified from 0x06871C7C: ldr s8, [x19, #0x144])
    infoMaxHp:     0x148
  };

  const TICK_C_SRC = [
    '#include <gum/guminterceptor.h>',
    '#define MAX_SLOTS 64',
    'static void* g_ptrs[MAX_SLOTS];',
    'static unsigned int g_seen[MAX_SLOTS];',
    'static unsigned int g_tick = 0;',
    '__attribute__((visibility("default"))) void set_tick(unsigned int t) { g_tick = t; }',
    '__attribute__((visibility("default"))) void* get_ptrs(void) { return (void*)g_ptrs; }',
    '__attribute__((visibility("default"))) void* get_seen(void) { return (void*)g_seen; }',
    '__attribute__((visibility("default"))) void on_pawn_tick(GumInvocationContext* ic) {',
    '  void* p = gum_invocation_context_get_nth_argument(ic, 0);',
    '  if (!p) return;',
    '  int empty = -1;',
    '  for (int i = 0; i < MAX_SLOTS; i++) {',
    '    if (g_ptrs[i] == p) { g_seen[i] = g_tick; return; }',
    '    if (empty < 0 && (g_ptrs[i] == 0 || (g_tick - g_seen[i]) > 180)) empty = i;',
    '  }',
    '  if (empty >= 0) { g_ptrs[empty] = p; g_seen[empty] = g_tick; }',
    '}'
  ].join('\n');

  const CFG = { W: 2400, H: 1080, scanIntervalMs: 25, maxDist: 450, maxBoxes: 40, staleTicks: 180 };
  const registry = new Map();
  const nickCache = new Map();
  const headTfCache = new Map();
  const state = {
    base: null,
    ready: false,
    inScan: false,
    lastScanMs: 0,
    ticks: 0,
    pawnListOff: -1,
    playerCamObj: null,
    capturedCam: null,
    cm: null,
    cmSetTick: null,
    cmPtrs: null,
    cmSeen: null,
    nf: Object.create(null),
    buf: null,
    bridge: null,
    addrs: Object.create(null)
  };

  function initNative() {
    if (state.buf) return true;
    try {
      state.buf = Memory.alloc(64);
      state.nf.tfPos  = new NativeFunction(addr(R.tfPosInternal), 'void', ['pointer', 'pointer']);
      state.nf.w2sInt = new NativeFunction(addr(R.camW2SInt),     'void', ['pointer', 'pointer', 'pointer', 'pointer']);
      return true;
    } catch (e) { return false; }
  }

  function addr(rva) {
    let a = state.addrs[rva];
    if (!a) { a = state.base.add(rva); state.addrs[rva] = a; }
    return a;
  }

  // Verify function is decrypted ARM64 in RAM before invoking (avoids SIGILL exceptions & GC lag)
  function isDecrypted(rva) {
    try {
      const w = addr(rva).readU32();
      const top = (w >>> 24) & 0xff;
      return (w === 0xd65f03c0) || (top === 0xa9 || top === 0xd1 || top === 0xf9 || top === 0xb9 || top === 0x39 || top === 0xbd || top === 0x6d || top === 0xf8 || top === 0x17 || top === 0x14 || top === 0x90 || top === 0xb0 || top === 0xf0);
    } catch (e) { return false; }
  }

  function getNF(rva, retType) {
    const k = retType + ':' + rva;
    let f = state.nf[k];
    if (!f) {
      f = new NativeFunction(addr(rva), retType, ['pointer']);
      state.nf[k] = f;
    }
    return f;
  }

  function callP(rva, p) {
    try {
      const r = getNF(rva, 'pointer')(p || ptr(0));
      return (r && !r.isNull()) ? r : null;
    } catch (e) { return null; }
  }

  function callI(rva, p) {
    try {
      return getNF(rva, 'int')(p || ptr(0));
    } catch (e) { return null; }
  }

  let lastTfErr = 61;
  function callTfPos(tfPtr) {
    try {
      state.buf.writeFloat(0); state.buf.add(4).writeFloat(0); state.buf.add(8).writeFloat(0);
      state.nf.tfPos(tfPtr, state.buf);
      const x = state.buf.readFloat(), y = state.buf.add(4).readFloat(), z = state.buf.add(8).readFloat();
      if (!isFinite(x) || !isFinite(y) || !isFinite(z) || Math.abs(x) > 1e6 || Math.abs(y) > 1e6 || Math.abs(z) > 1e6) {
        lastTfErr = 63;
        return null;
      }
      return [x, y, z];
    } catch (e) {
      lastTfErr = 62;
      return null;
    }
  }

  function callW2S(camPtr, pos) {
    try {
      const inBuf = state.buf;
      const outBuf = state.buf.add(16);
      inBuf.writeFloat(pos[0]); inBuf.add(4).writeFloat(pos[1]); inBuf.add(8).writeFloat(pos[2]);
      outBuf.writeFloat(0); outBuf.add(4).writeFloat(0); outBuf.add(8).writeFloat(0);
      state.nf.w2sInt(camPtr, camPtr, inBuf, outBuf);
      const x = outBuf.readFloat(), y = outBuf.add(4).readFloat(), z = outBuf.add(8).readFloat();
      if (!isFinite(x) || !isFinite(y) || !isFinite(z)) return null;
      return [x, y, z];
    } catch (e) { return null; }
  }

  const MIN_PTR = ptr('0x10000000');
  const PTR_MASK = ptr('0xffffffffffff');
  function isValidPtr(q) {
    return q && !q.isNull() && q.and(PTR_MASK).compare(MIN_PTR) >= 0;
  }

  function rdPtr(p, off) {
    try {
      const q = p.add(off).readPointer();
      return isValidPtr(q) ? q : null;
    } catch (e) { return null; }
  }

  function rdU8(p, off) {
    try { return p.add(off).readU8(); } catch (e) { return 0; }
  }

  function rdS32(p, off) {
    try { return p.add(off).readS32(); } catch (e) { return null; }
  }

  function rdF32(p, off) {
    try {
      const v = p.add(off).readFloat();
      return isFinite(v) ? v : null;
    } catch (e) { return null; }
  }

  function readStr(sp) {
    if (!sp || sp.isNull()) return '';
    try {
      const len = sp.add(0x10).readS32();
      if (!(len > 0) || len > 32) return '';
      const s = sp.add(0x14).readUtf16String(len);
      return s ? s.replace(/[\u0000-\u001f]/g, '').trim().slice(0, 24) : '';
    } catch (e) { return ''; }
  }

  function isBotInfo(info) {
    return (rdU8(info, 0x89) || rdU8(info, 0x8A) || rdU8(info, 0x8B) ||
            rdU8(info, 0x8C) || rdU8(info, 0x8D) || rdU8(info, 0x90)) !== 0;
  }

  function isValidCam(c) {
    return c && !c.isNull() && rdPtr(c, OFF.cachedPtr) !== null;
  }

  function getActiveCamera() {
    if (isDecrypted(R.camMain)) {
      const c = callP(R.camMain, null);
      if (isValidCam(c)) return { ptr: c, src: 1 };
    }
    if (state.playerCamObj) {
      const c = callP(R.curCam, state.playerCamObj);
      if (isValidCam(c)) return { ptr: c, src: 2 };
    }
    const wc = callP(R.worldCamFn, null);
    if (isValidCam(wc)) return { ptr: wc, src: 3 };
    if (state.capturedCam && isValidCam(state.capturedCam)) {
      return { ptr: state.capturedCam, src: 4 };
    }
    return null;
  }

  function getPawnPosition(pawn) {
    lastTfErr = 61;
    let tf = rdPtr(pawn, OFF.pawnTf);
    if (tf && rdPtr(tf, OFF.cachedPtr)) {
      const p = callTfPos(tf);
      if (p) return p;
    }
    tf = rdPtr(pawn, OFF.pawnUpperTf);
    if (tf && rdPtr(tf, OFF.cachedPtr)) {
      const p = callTfPos(tf);
      if (p) return [p[0], p[1] - 0.45, p[2]];
    }
    tf = rdPtr(pawn, OFF.pawnCamSockTf);
    if (tf && rdPtr(tf, OFF.cachedPtr)) {
      const p = callTfPos(tf);
      if (p) return [p[0], p[1] - 0.70, p[2]];
    }
    tf = callP(R.headBoneTf, pawn);
    if (isValidPtr(tf) && rdPtr(tf, OFF.cachedPtr)) {
      const p = callTfPos(tf);
      if (p) return [p[0], p[1] - 0.80, p[2]];
    }
    return null;
  }

  function ensureBridge() {
    if (state.bridge) return true;
    const cm = Process.findModuleByName('libCFAdmin.so') || Process.findModuleByName('liblglCFL.so');
    if (!cm) return false;
    const bBegin  = cm.findExportByName('cfl_esp_begin_frame') || cm.findExportByName('owm_esp_begin_frame');
    const bPush   = cm.findExportByName('cfl_esp_push_enemy')  || cm.findExportByName('owm_esp_push_enemy');
    const bCommit = cm.findExportByName('cfl_esp_commit_frame')|| cm.findExportByName('owm_esp_commit_frame');
    const bWH     = cm.findExportByName('cfl_esp_get_screen_wh')|| cm.findExportByName('owm_esp_get_screen_wh');
    const bDiag   = cm.findExportByName('cfl_esp_set_diag');
    if (!bBegin || !bPush || !bCommit || !bWH) return false;
    state.bridge = {
      begin:   new NativeFunction(bBegin,  'void', ['int', 'int']),
      push:    new NativeFunction(bPush,   'void', ['float', 'float', 'float', 'float', 'float', 'float', 'float', 'uint32', 'int', 'pointer']),
      commit:  new NativeFunction(bCommit, 'void', []),
      wh:      new NativeFunction(bWH,     'uint32', []),
      diag:    bDiag ? new NativeFunction(bDiag, 'void', ['int', 'int', 'int', 'int']) : function () {},
      nameBuf: Memory.alloc(64)
    };
    return true;
  }

  function isValidPawnList(listObj) {
    if (!listObj || listObj.isNull()) return null;
    const count = rdS32(listObj, OFF.listSize);
    if (count === null || count <= 0 || count > 64) return null;
    const itemsArr = rdPtr(listObj, OFF.listItems);
    if (!itemsArr) return null;
    const maxLen = rdS32(itemsArr, OFF.arrMaxLen);
    if (maxLen === null || maxLen < count || maxLen > 512) return null;
    // Semantically validate at least one element is a real WNEngine.Pawn (has PlayerInfo @ +0x418 with valid m_MaxHealth @ +0x148)
    for (let i = 0; i < Math.min(count, 4); i++) {
      const p = rdPtr(itemsArr, OFF.arrData + i * 8);
      if (!p) continue;
      const info = rdPtr(p, OFF.pawnInfo);
      if (!info) continue;
      const maxHp = rdS32(info, OFF.infoMaxHp);
      if (maxHp !== null && maxHp >= 50 && maxHp <= 50000) {
        return { count: count, itemsArr: itemsArr };
      }
    }
    return null;
  }

  function findPlayerPawnList(baseGame) {
    if (state.pawnListOff >= 0) {
      const res = isValidPawnList(rdPtr(baseGame, state.pawnListOff));
      if (res) return res;
      state.pawnListOff = -1;
    }
    for (let off = 0x20; off <= 0x1A0; off += 8) {
      const res = isValidPawnList(rdPtr(baseGame, off));
      if (res) {
        state.pawnListOff = off;
        return res;
      }
    }
    return null;
  }

  function scanOnMainThread() {
    if (!state.ready || state.inScan) return;
    const now = Date.now();
    if (now - state.lastScanMs < CFG.scanIntervalMs) return;
    state.lastScanMs = now;
    state.inScan = true;
    try {
      if (!ensureBridge()) return;
      const packed = state.bridge.wh();
      const ow = (packed >>> 16) & 0xffff;
      const oh = packed & 0xffff;
      if (ow >= 320 && oh >= 240) { CFG.W = ow; CFG.H = oh; }

      // 1. Collect candidate pawns: fast path via BaseGame (only if callee decrypted), fallback to Pawn.Tick registry
      const pawns = [];
      let usedBaseGame = false;
      if (isDecrypted(R.getGameCallee)) {
        const baseGame = callP(R.getGame, null);
        const foundList = baseGame ? findPlayerPawnList(baseGame) : null;
        if (foundList) {
          usedBaseGame = true;
          for (let i = 0; i < foundList.count; i++) {
            const p = rdPtr(foundList.itemsArr, OFF.arrData + i * 8);
            if (p) pawns.push(p);
          }
        }
      }
      if (!usedBaseGame) {
        const curTick = state.ticks >>> 0;
        if (state.cmPtrs && state.cmSeen) {
          for (let i = 0; i < 64; i++) {
            const p = state.cmPtrs.add(i * 8).readPointer();
            if (!isValidPtr(p)) continue;
            const s = state.cmSeen.add(i * 4).readU32();
            if (((curTick - s) >>> 0) <= CFG.staleTicks) {
              pawns.push(p);
            }
          }
        } else {
          registry.forEach(function (entry, key) {
            if (curTick - entry.seen > CFG.staleTicks || curTick < entry.seen) {
              registry.delete(key);
            } else {
              pawns.push(entry.ptr);
            }
          });
        }
      }

      const count = pawns.length;
      if (count === 0) {
        state.bridge.begin(0, 0);
        state.bridge.commit();
        const camInfo0 = getActiveCamera();
        const w2sOk0 = isDecrypted(R.camW2SInt);
        state.bridge.diag(state.ticks, 0, camInfo0 ? (w2sOk0 ? camInfo0.src : -camInfo0.src) : 0, 0);
        return;
      }

      // 2. LocalPawn + LocalCamp + LocalPos
      const localPawn = callP(R.getLocalPawn, null);
      let localInfo = null;
      let localCamp = -1;
      let localPos = null;
      if (localPawn) {
        localInfo = rdPtr(localPawn, OFF.pawnInfo);
        if (localInfo) {
          const c = rdS32(localInfo, OFF.infoCamp);
          if (c !== null) localCamp = c;
        }
        localPos = getPawnPosition(localPawn);
      }

      // 3. Active Camera + W2S readiness
      const camInfo = getActiveCamera();
      const w2sOk = isDecrypted(R.camW2SInt);
      if (!camInfo || !w2sOk) {
        state.bridge.begin(0, 0);
        state.bridge.commit();
        state.bridge.diag(state.ticks, count, camInfo ? (w2sOk ? camInfo.src : -camInfo.src) : 0, 0);
        return;
      }
      const camPtr = camInfo.ptr;

      const gameW = (isDecrypted(R.screenW) ? callI(R.screenW, null) : 0) || CFG.W;
      const gameH = (isDecrypted(R.screenH) ? callI(R.screenH, null) : 0) || CFG.H;
      const scaleX = (gameW > 0) ? (CFG.W / gameW) : 1.0;
      const scaleY = (gameH > 0) ? (CFG.H / gameH) : 1.0;

      // Detect FFA mode (if < 2 distinct camps among alive pawns)
      let campMask = 0, distinctCamps = 0;
      for (let i = 0; i < count && distinctCamps < 2; i++) {
        const pp = pawns[i];
        if (!pp || rdU8(pp, OFF.pawnAlive) === 0) continue;
        const pi = rdPtr(pp, OFF.pawnInfo);
        if (!pi) continue;
        const c = rdS32(pi, OFF.infoCamp);
        if (c !== null && c >= 0 && c < 32) {
          const bit = 1 << c;
          if ((campMask & bit) === 0) { campMask |= bit; distinctCamps++; }
        }
      }
      const isFFA = distinctCamps < 2;

      const items = [];
      let totalPlayers = 0, totalBots = 0;
      let maxFail = 0;

      for (let i = 0; i < count; i++) {
        const pawn = pawns[i];
        if (!pawn) continue;
        if (localPawn && pawn.equals(localPawn)) { if (maxFail < 1) maxFail = 1; continue; }
        if (rdU8(pawn, OFF.pawnAlive) === 0) { if (maxFail < 2) maxFail = 2; continue; }

        const info = rdPtr(pawn, OFF.pawnInfo);
        if (!info) { if (maxFail < 3) maxFail = 3; continue; }
        if (localInfo && info.equals(localInfo)) { if (maxFail < 4) maxFail = 4; continue; }

        const camp = rdS32(info, OFF.infoCamp);
        if (!isFFA && localCamp !== -1 && camp !== null && camp === localCamp) { if (maxFail < 4) maxFail = 4; continue; }

        const hp = rdF32(info, OFF.infoHp);
        if (hp === null || hp <= 0.0) { if (maxFail < 5) maxFail = 5; continue; }
        const maxHp = rdS32(info, OFF.infoMaxHp) || 100;

        const rootPos = getPawnPosition(pawn);
        if (!rootPos) { if (maxFail < lastTfErr) maxFail = lastTfErr; continue; }

        let dist = 0;
        if (localPos) {
          const dx = rootPos[0] - localPos[0], dy = rootPos[1] - localPos[1], dz = rootPos[2] - localPos[2];
          dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
          if (dist < 0.5 || dist > CFG.maxDist) { if (maxFail < 7) maxFail = 7; continue; }
        }

        let headPos = null;
        const pKey = pawn.toString();
        let htf = headTfCache.get(pKey);
        if (htf === undefined) {
          htf = callP(R.headBoneTf, pawn);
          if (headTfCache.size > 64) headTfCache.clear();
          headTfCache.set(pKey, isValidPtr(htf) ? htf : null);
        }
        if (htf && rdPtr(htf, OFF.cachedPtr)) {
          const hb = callTfPos(htf);
          if (hb) {
            const dyH = hb[1] - rootPos[1];
            if (dyH > 0.30 && dyH < 1.80) {
              headPos = [hb[0], hb[1] + 0.08, hb[2]];
            }
          }
        }
        if (!headPos) {
          headPos = [rootPos[0], rootPos[1] + 0.85, rootPos[2]];
        }

        const headWS = callW2S(camPtr, headPos);
        const rootWS = callW2S(camPtr, rootPos);
        if (!headWS || !rootWS) { if (maxFail < 8) maxFail = 8; continue; }
        if (headWS[2] <= 0.05 || rootWS[2] <= 0.05) { if (maxFail < 9) maxFail = 9; continue; }

        let headX = headWS[0] * scaleX;
        let headY = CFG.H - (headWS[1] * scaleY);
        const rootX = rootWS[0] * scaleX;
        const rootY = CFG.H - (rootWS[1] * scaleY);

        // Keep close-range box height proportional
        const rawH = Math.abs(rootY - headY);
        const maxH = CFG.H * 0.55;
        if (rawH > maxH) {
          headY = rootY - maxH;
        }

        const bot = isBotInfo(info);
        if (bot) totalBots++; else totalPlayers++;
        const iKey = info.toString();
        let nick = nickCache.get(iKey);
        if (nick === undefined) {
          nick = readStr(rdPtr(info, OFF.infoNick));
          if (nickCache.size > 128) nickCache.clear();
          nickCache.set(iKey, nick);
        }

        items.push({
          headX: headX, headY: headY,
          feetX: rootX, feetY: rootY,
          dist: dist,
          hp: hp,
          maxHp: (maxHp > 0) ? maxHp : 100.0,
          camp: (camp !== null ? camp : 0) >>> 0,
          bot: bot ? 1 : 0,
          name: nick || (bot ? 'BOT' : 'Enemy')
        });
      }

      items.sort(function (a, b) { return a.dist - b.dist; });
      if (items.length > CFG.maxBoxes) items.length = CFG.maxBoxes;

      state.bridge.begin(totalPlayers, totalBots);
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        state.bridge.nameBuf.writeUtf8String(it.name);
        state.bridge.push(it.headX, it.headY, it.feetX, it.feetY, it.dist, it.hp, it.maxHp, it.camp, it.bot, state.bridge.nameBuf);
      }
      state.bridge.commit();
      state.bridge.diag(state.ticks, count, camInfo.src, items.length > 0 ? items.length : -maxFail);
    } catch (e) {
    } finally {
      state.inScan = false;
    }
  }

  function installHooks() {
    // Single per-frame PLAIN hook on WNEngine.PlayerCamera.LateUpdate -> zero lag!
    try {
      Interceptor.attach(addr(R.camLateUpdate), {
        onEnter: function (args) {
          if (args[0] && !args[0].isNull()) state.playerCamObj = args[0];
        },
        onLeave: function () {
          state.ticks = (state.ticks + 1) & 0x7fffffff;
          if (state.cmSetTick) state.cmSetTick(state.ticks);
          scanOnMainThread();
        }
      });
    } catch (e) {}

    // Native C Pawn.Tick collector (zero QuickJS calls/allocations per tick -> no GC lag)
    let nativeTickOk = false;
    try {
      const cm = new CModule(TICK_C_SRC);
      state.cm = cm; // keep strong ref so QuickJS never GCs/unmaps it
      state.cmSetTick = new NativeFunction(cm.set_tick, 'void', ['uint32']);
      state.cmPtrs = new NativeFunction(cm.get_ptrs, 'pointer', [])();
      state.cmSeen = new NativeFunction(cm.get_seen, 'pointer', [])();
      Interceptor.attach(addr(R.pawnTick), { onEnter: cm.on_pawn_tick });
      nativeTickOk = true;
    } catch (e) {}

    if (!nativeTickOk) {
      try {
        Interceptor.attach(addr(R.pawnTick), {
          onEnter: function (args) {
            if ((state.ticks & 7) !== 0) return;
            const p = args[0];
            if (!p || p.isNull()) return;
            const k = p.toString();
            const e = registry.get(k);
            if (e) {
              e.seen = state.ticks;
            } else {
              registry.set(k, { ptr: p, seen: state.ticks });
            }
          }
        });
      } catch (e) {}
    }

    // Lightweight fallback capture when FOV changes
    try {
      Interceptor.attach(addr(R.camSetFov), {
        onEnter: function (args) {
          if (!state.inScan && isValidCam(args[0])) state.capturedCam = args[0];
        }
      });
    } catch (e) {}
  }

  let seenAt = 0;
  function boot() {
    if (state.ready) return;
    const mod = Process.findModuleByName(MODULE_NAME);
    if (!mod) { setTimeout(boot, 500); return; }
    if (!seenAt) {
      seenAt = Date.now();
      setTimeout(boot, 3000);
      return;
    }
    state.base = mod.base;
    if (!initNative()) { setTimeout(boot, 1000); return; }
    installHooks();
    state.ready = true;
    if (ensureBridge()) {
      state.bridge.diag(0, 0, 0, 0);
    }
  }
  setTimeout(boot, 1000);
})();
