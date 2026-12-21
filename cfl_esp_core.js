'use strict';

/*
 * cfl_esp_core.js — CrossFire Legends 1.0.21.100 (com.vnggames.cfl.crossfirelegends), arm64, Frida.
 * Online hot-reloadable (upload to https://owmkey.click/lib/cfl_esp_core.js — no APK reinstall needed!).
 *
 * Multi-source camera acquisition (reports cam=1..6 in LGL header diag):
 *   1: WNEngine.PlayerCamera.get_WorldCamera()
 *   2: WNEngine.PlayerCamera.GetWorldCamera()
 *   3: WNEngine.PlayerCamera.get_CurCamera(playerCamObj)
 *   4: UnityEngine.Camera.get_allCameras() (picks perspective gameplay camera, fov 25..125)
 *   5: Live captured Camera* from hooked Camera.get_fieldOfView/set_fieldOfView/WorldToScreenPoint/get_worldToCameraMatrix
 *   6: UnityEngine.Camera.get_main() / get_current()
 */

(function () {
  const MODULE_NAME = 'libil2cpp.so';

  // Verified libil2cpp.so RVAs (dump_cfl_1.0.21.100.cs) by OffWork
  const R = {
    worldCam:      0x06842650, // WNEngine.PlayerCamera.get_WorldCamera() [static]
    worldCamFn:    0x06857B98, // WNEngine.PlayerCamera.GetWorldCamera() [static]
    curCam:        0x06857450, // WNEngine.PlayerCamera.get_CurCamera() [instance]
    camLateUpdate: 0x068596E0, // WNEngine.PlayerCamera.LateUpdate() [instance]

    camMain:       0x092A48D0, // UnityEngine.Camera.get_main() [static]
    camCurrent:    0x092A492C, // UnityEngine.Camera.get_current() [static]
    camAll:        0x092A4A4C, // UnityEngine.Camera.get_allCameras() [static -> Camera[]]
    camFov:        0x092A0F60, // UnityEngine.Camera.get_fieldOfView()
    camSetFov:     0x092A0FCC, // UnityEngine.Camera.set_fieldOfView(float)
    camW2CM:       0x092A2B60, // UnityEngine.Camera.get_worldToCameraMatrix()
    camW2S:        0x092A4224, // UnityEngine.Camera.WorldToScreenPoint(Vector3)
    screenW:       0x093F41E0, // UnityEngine.Screen.get_width()
    screenH:       0x093F423C, // UnityEngine.Screen.get_height()

    pawnPos:       0x04552FB8, // WNEngine.Pawn.get_Position()
    pawnHeadReal:  0x04554404, // WNEngine.Pawn.GetRealPawnHeadPosition()
    pawnHead:      0x04554328, // WNEngine.Pawn.get_PlayerHeadPosition()
    pawnHp:        0x04552C64, // WNEngine.Pawn.get_Health()
    pawnMaxHp:     0x04552A94, // WNEngine.Pawn.get_MaxHealth()
    pawnAlive:     0x04553AFC, // WNEngine.Pawn.get_IsAlive()
    pawnDead:      0x0458FBC8, // WNEngine.Pawn.IsDead()
    pawnCamp:      0x04553D98, // WNEngine.Pawn.get_Camp()
    pawnName:      0x04553E54, // WNEngine.Pawn.get_PlayerName()
    pawnIsLocal:   0x045540A0  // WNEngine.Pawn.IsLocalPlayer()
  };

  // Verified Pawn hierarchy InitPawn/Tick RVAs
  const HOOKS = [
    ['WNEngine.Pawn.InitPawn',             0x045568DC, false],
    ['WNEngine.Pawn.Tick',                 0x0455A1BC, true],
    ['WNEngine.Pawn.TickSimulate',         0x0458EDE0, true],
    ['WNPVPGame.PVPPlayerPawn.InitPawn',   0x03ED2348, false],
    ['WNPVPGame.PVPPlayerPawn.Tick',       0x03ED84D0, true],
    ['WNMPGame.MPPawn.InitPawn',           0x053F6090, false],
    ['WNMPGame.MPPawn.Tick',               0x053F7058, true],
    ['WNGameBase.NetWorkAIPawn.InitPawn',  0x04CEBBB8, false],
    ['WNGameBase.NetWorkAIPawn.TickSim',   0x04CF124C, true]
  ];

  const C_SRC = [
    'typedef struct { float x, y, z; } V3;',
    '__attribute__((visibility("default"))) void* p_call(void* fn, void* a) { return ((void*(*)(void*))fn)(a); }',
    '__attribute__((visibility("default"))) float f_call(void* fn, void* a) { return ((float(*)(void*))fn)(a); }',
    '__attribute__((visibility("default"))) int i_call(void* fn, void* a) { return ((int(*)(void*))fn)(a); }',
    '__attribute__((visibility("default"))) void v3_get(void* fn, void* a, float* o) { V3 v = ((V3(*)(void*))fn)(a); o[0]=v.x; o[1]=v.y; o[2]=v.z; }',
    '__attribute__((visibility("default"))) void w2s_call(void* fn, void* cam, float x, float y, float z, float* o) { V3 in={x,y,z}; V3 v = ((V3(*)(void*, V3))fn)(cam, in); o[0]=v.x; o[1]=v.y; o[2]=v.z; }'
  ].join('\n');

  const CFG = { W: 2400, H: 1080, scanIntervalMs: 16, maxDist: 450, maxPawns: 160, ttlMs: 6000, maxBoxes: 32 };
  const state = {
    base: null,
    ready: false,
    inScan: false,
    lastScanMs: 0,
    ticks: 0,
    playerCamObj: null,
    capturedCam: null,
    capturedCamAt: 0,
    fn: null,
    buf: null,
    bridge: null,
    addrs: Object.create(null),
    registry: new Map()
  };

  function initNative() {
    if (state.fn) return true;
    try {
      const cm = new CModule(C_SRC);
      state.buf = Memory.alloc(64);
      state.fn = {
        p:   new NativeFunction(cm.p_call,   'pointer', ['pointer', 'pointer']),
        f:   new NativeFunction(cm.f_call,   'float',   ['pointer', 'pointer']),
        i:   new NativeFunction(cm.i_call,   'int',     ['pointer', 'pointer']),
        v3:  new NativeFunction(cm.v3_get,   'void',    ['pointer', 'pointer', 'pointer']),
        w2s: new NativeFunction(cm.w2s_call, 'void',    ['pointer', 'pointer', 'float', 'float', 'float', 'pointer'])
      };
      return true;
    } catch (e) { return false; }
  }

  function addr(rva) {
    let a = state.addrs[rva];
    if (!a) { a = state.base.add(rva); state.addrs[rva] = a; }
    return a;
  }

  function callP(rva, p) {
    try {
      const r = state.fn.p(addr(rva), p || ptr(0));
      return (r && !r.isNull()) ? r : null;
    } catch (e) { return null; }
  }

  function callF(rva, p) {
    try {
      const v = state.fn.f(addr(rva), p || ptr(0));
      return isFinite(v) ? v : null;
    } catch (e) { return null; }
  }

  function callI(rva, p) {
    try {
      return state.fn.i(addr(rva), p || ptr(0));
    } catch (e) { return null; }
  }

  function callV3(rva, p) {
    try {
      state.fn.v3(addr(rva), p, state.buf);
      const x = state.buf.readFloat(), y = state.buf.add(4).readFloat(), z = state.buf.add(8).readFloat();
      if (!isFinite(x) || !isFinite(y) || !isFinite(z)) return null;
      if (Math.abs(x) > 1e6 || Math.abs(y) > 1e6 || Math.abs(z) > 1e6) return null;
      return [x, y, z];
    } catch (e) { return null; }
  }

  function callW2S(camPtr, pos) {
    try {
      state.fn.w2s(addr(R.camW2S), camPtr, pos[0], pos[1], pos[2], state.buf);
      const x = state.buf.readFloat(), y = state.buf.add(4).readFloat(), z = state.buf.add(8).readFloat();
      if (!isFinite(x) || !isFinite(y) || !isFinite(z)) return null;
      return [x, y, z];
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

  function isValidCameraObj(c) {
    if (!c || c.isNull()) return false;
    try {
      // UnityEngine.Object.m_CachedPtr at +0x10 must be non-null
      const nativePtr = c.add(0x10).readPointer();
      return nativePtr && !nativePtr.isNull();
    } catch (e) { return false; }
  }

  function getActiveCamera() {
    let cam = callP(R.worldCam, null);
    if (isValidCameraObj(cam)) return { ptr: cam, src: 1 };

    cam = callP(R.worldCamFn, null);
    if (isValidCameraObj(cam)) return { ptr: cam, src: 2 };

    if (state.playerCamObj) {
      cam = callP(R.curCam, state.playerCamObj);
      if (isValidCameraObj(cam)) return { ptr: cam, src: 3 };
    }

    // Source 4: Camera.get_allCameras() -> pick first valid gameplay perspective camera (fov 20..125)
    try {
      const arr = callP(R.camAll, null);
      if (arr && !arr.isNull()) {
        const len = arr.add(0x18).readU32();
        if (len > 0 && len <= 32) {
          let fallbackCam = null;
          for (let i = 0; i < len; i++) {
            const c = arr.add(0x20 + i * 8).readPointer();
            if (!isValidCameraObj(c)) continue;
            if (!fallbackCam) fallbackCam = c;
            const fov = callF(R.camFov, c);
            if (fov !== null && fov >= 20 && fov <= 125) {
              return { ptr: c, src: 4 };
            }
          }
          if (fallbackCam) return { ptr: fallbackCam, src: 4 };
        }
      }
    } catch (e) {}

    // Source 5: Live Camera* captured from hooked Camera instance methods
    if (state.capturedCam && (Date.now() - state.capturedCamAt < 5000) && isValidCameraObj(state.capturedCam)) {
      return { ptr: state.capturedCam, src: 5 };
    }

    cam = callP(R.camMain, null);
    if (isValidCameraObj(cam)) return { ptr: cam, src: 6 };

    cam = callP(R.camCurrent, null);
    if (isValidCameraObj(cam)) return { ptr: cam, src: 6 };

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

      for (const [k, v] of state.registry) {
        if (now - v.seen > CFG.ttlMs) state.registry.delete(k);
      }

      const camInfo = getActiveCamera();
      if (!camInfo) {
        state.bridge.begin(0, 0);
        state.bridge.commit();
        state.bridge.diag(state.ticks, state.registry.size, 0, 0);
        return;
      }
      const camPtr = camInfo.ptr;

      const gameW = callI(R.screenW, null) || CFG.W;
      const gameH = callI(R.screenH, null) || CFG.H;
      const scaleX = (gameW > 0) ? (CFG.W / gameW) : 1.0;
      const scaleY = (gameH > 0) ? (CFG.H / gameH) : 1.0;

      // Pass 1: locate local player position & camp
      let localCamp = -1;
      let localPos = null;
      for (const e of state.registry.values()) {
        try {
          if ((callI(R.pawnIsLocal, e.p) & 0xff) !== 0) {
            const c = callI(R.pawnCamp, e.p);
            if (c !== null) localCamp = c;
            localPos = callV3(R.pawnPos, e.p);
            break;
          }
        } catch (err) {}
      }

      // Pass 2: collect enemy pawns
      const items = [];
      for (const e of state.registry.values()) {
        try {
          const p = e.p;
          if ((callI(R.pawnIsLocal, p) & 0xff) !== 0) continue;
          if ((callI(R.pawnAlive, p) & 0xff) === 0) continue;
          if ((callI(R.pawnDead, p) & 0xff) !== 0) continue;

          const camp = callI(R.pawnCamp, p);
          if (localCamp !== -1 && camp !== null && camp === localCamp) continue;

          const feet = callV3(R.pawnPos, p);
          if (!feet) continue;
          if (feet[0] === 0 && feet[1] === 0 && feet[2] === 0) continue;

          let dist = 0;
          if (localPos) {
            const dx = feet[0] - localPos[0], dy = feet[1] - localPos[1], dz = feet[2] - localPos[2];
            dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
            if (dist < 1.0 || dist > CFG.maxDist) continue;
          }

          let head = callV3(R.pawnHeadReal, p) || callV3(R.pawnHead, p);
          if (!head || Math.abs(head[1] - feet[1]) > 3.5) {
            head = [feet[0], feet[1] + 1.65, feet[2]];
          }

          const feetWS = callW2S(camPtr, feet);
          const headWS = callW2S(camPtr, head);
          if (!feetWS || !headWS) continue;
          if (feetWS[2] <= 0.05 || headWS[2] <= 0.05) continue;

          const feetX = feetWS[0] * scaleX;
          const feetY = CFG.H - (feetWS[1] * scaleY);
          const headX = headWS[0] * scaleX;
          const headY = CFG.H - (headWS[1] * scaleY);

          const hp = callF(R.pawnHp, p);
          const maxHp = callF(R.pawnMaxHp, p);
          const name = readStr(callP(R.pawnName, p));

          items.push({
            headX: headX, headY: headY,
            feetX: feetX, feetY: feetY,
            dist: dist,
            hp: (hp !== null && hp >= 0) ? hp : 100.0,
            maxHp: (maxHp !== null && maxHp > 0) ? maxHp : 100.0,
            camp: (camp !== null ? camp : 0) >>> 0,
            name: name || 'Enemy'
          });
        } catch (err) {}
      }

      items.sort(function (a, b) { return a.dist - b.dist; });
      if (items.length > CFG.maxBoxes) items.length = CFG.maxBoxes;

      state.bridge.begin(items.length, 0);
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        state.bridge.nameBuf.writeUtf8String(it.name);
        state.bridge.push(it.headX, it.headY, it.feetX, it.feetY, it.dist, it.hp, it.maxHp, it.camp, 0, state.bridge.nameBuf);
      }
      state.bridge.commit();
      state.bridge.diag(state.ticks, state.registry.size, camInfo.src, items.length);
    } catch (e) {
    } finally {
      state.inScan = false;
    }
  }

  function notePawn(p, isTick) {
    if (!p || p.isNull()) return;
    if ((p.toUInt32() & 7) !== 0) return;
    const k = p.toString();
    const now = Date.now();
    const e = state.registry.get(k);
    if (e) {
      e.seen = now;
    } else if (state.registry.size < CFG.maxPawns) {
      state.registry.set(k, { p: p, seen: now });
    }
    if (isTick) {
      state.ticks = (state.ticks + 1) & 0x7fffffff;
      scanOnMainThread();
    }
  }

  function noteCamera(c) {
    if (!c || c.isNull() || state.inScan) return;
    if (!isValidCameraObj(c)) return;
    state.capturedCam = c;
    state.capturedCamAt = Date.now();
  }

  function installHooks() {
    for (let i = 0; i < HOOKS.length; i++) {
      const isTick = HOOKS[i][2];
      try {
        Interceptor.attach(addr(HOOKS[i][1]), {
          onEnter: function (args) { notePawn(args[0], isTick); }
        });
      } catch (e) {}
    }

    // Hook PlayerCamera.LateUpdate
    try {
      Interceptor.attach(addr(R.camLateUpdate), {
        onEnter: function (args) {
          if (args[0] && !args[0].isNull()) state.playerCamObj = args[0];
        },
        onLeave: function () { scanOnMainThread(); }
      });
    } catch (e) {}

    // Passively capture live UnityEngine.Camera* whenever the game calls Camera methods
    for (const rva of [R.camSetFov, R.camFov, R.camW2S, R.camW2CM]) {
      try {
        Interceptor.attach(addr(rva), {
          onEnter: function (args) { noteCamera(args[0]); }
        });
      } catch (e) {}
    }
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
