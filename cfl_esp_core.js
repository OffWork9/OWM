'use strict';

/*
 * cfl_esp_core.js — CrossFire Legends 1.0.21.100 (com.vnggames.cfl.crossfirelegends), arm64, Frida.
 * 100% PLAIN-ONLY + DIRECT MEMORY READS (ZERO XOR-0x74 encrypted function calls -> ZERO 10s stutter!).
 *
 * Verified from libil2cpp.so disassembly + dump_cfl_1.0.21.100.cs:
 *   PLAIN functions:
 *     - Component.get_transform        0x092AF4A4
 *     - Transform.get_position         0x08FA1E90
 *     - Camera.get_fieldOfView         0x092A0F60
 *     - Camera.set_fieldOfView         0x092A0FCC
 *     - PlayerCamera.GetWorldCamera    0x06857B98
 *     - PlayerCamera.get_CurCamera     0x06857450
 *     - PlayerCamera.LateUpdate        0x068596E0
 *     - WNEngine.Pawn.Tick             0x0455A1BC
 *   Direct Pawn field offsets (decoded from getter instructions):
 *     - pawn + 0x18   -> Transform* (m_CachedTransform)
 *     - pawn + 0x3F8  -> uint8 m_IsAlive (1 = alive, 0 = dead)
 *     - pawn + 0x418  -> PlayerInfo* -> +0x128 = int32 Camp (team)
 *   Native Unity 5.6 Camera:
 *     - cam + 0x10    -> m_CachedPtr -> auto-validated 4x4 WorldToClipMatrix
 */

(function () {
  const MODULE_NAME = 'libil2cpp.so';

  const R = {
    compTf:        0x092AF4A4, // PLAIN
    tfPos:         0x08FA1E90, // PLAIN
    camFov:        0x092A0F60, // PLAIN
    camSetFov:     0x092A0FCC, // PLAIN
    worldCamFn:    0x06857B98, // PLAIN
    curCam:        0x06857450, // PLAIN
    camLateUpdate: 0x068596E0, // PLAIN
    pawnTick:      0x0455A1BC  // PLAIN
  };

  const OFF = {
    cachedPtr:   0x10,   // UnityEngine.Object.m_CachedPtr
    pawnTf:      0x18,   // WNEngine.Pawn cached Transform*
    pawnAlive:   0x3F8,  // WNEngine.Pawn m_IsAlive (u8)
    pawnInfo:    0x418,  // WNEngine.Pawn PlayerInfo*
    infoCamp:    0x128   // PlayerInfo Camp (s32)
  };

  const C_SRC = [
    'typedef struct { float x, y, z; } V3;',
    '__attribute__((visibility("default"))) void* p_call(void* fn, void* a) { return ((void*(*)(void*))fn)(a); }',
    '__attribute__((visibility("default"))) float f_call(void* fn, void* a) { return ((float(*)(void*))fn)(a); }',
    '__attribute__((visibility("default"))) void v3_get(void* fn, void* a, float* o) { V3 v = ((V3(*)(void*))fn)(a); o[0]=v.x; o[1]=v.y; o[2]=v.z; }'
  ].join('\n');

  const CFG = { W: 2400, H: 1080, scanIntervalMs: 33, maxDist: 450, maxPawns: 96, ttlMs: 4000, maxBoxes: 32 };
  const state = {
    base: null,
    ready: false,
    inScan: false,
    lastScanMs: 0,
    ticks: 0,
    playerCamObj: null,
    capturedCam: null,
    capturedCamAt: 0,
    matOffset: 0,
    fn: null,
    buf: null,
    matBuf: new Float32Array(16),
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
        p:  new NativeFunction(cm.p_call, 'pointer', ['pointer', 'pointer']),
        f:  new NativeFunction(cm.f_call, 'float',   ['pointer', 'pointer']),
        v3: new NativeFunction(cm.v3_get, 'void',    ['pointer', 'pointer', 'pointer'])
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

  function callV3(rva, p) {
    try {
      state.fn.v3(addr(rva), p, state.buf);
      const x = state.buf.readFloat(), y = state.buf.add(4).readFloat(), z = state.buf.add(8).readFloat();
      if (!isFinite(x) || !isFinite(y) || !isFinite(z)) return null;
      if (Math.abs(x) > 1e6 || Math.abs(y) > 1e6 || Math.abs(z) > 1e6) return null;
      return [x, y, z];
    } catch (e) { return null; }
  }

  function rdPtr(p, off) {
    try {
      const q = p.add(off).readPointer();
      return (q && !q.isNull()) ? q : null;
    } catch (e) { return null; }
  }

  function rdU8(p, off) {
    try { return p.add(off).readU8(); } catch (e) { return -1; }
  }

  function rdS32(p, off) {
    try { return p.add(off).readS32(); } catch (e) { return null; }
  }

  function looksLikeViewProj(m) {
    for (let i = 0; i < 16; i++) {
      if (!isFinite(m[i]) || Math.abs(m[i]) > 1e5) return false;
    }
    // Unity column-major WorldToClipMatrix: w-row (m[3], m[7], m[11]) is unit-length camera forward
    const wLenSq = m[3] * m[3] + m[7] * m[7] + m[11] * m[11];
    if (wLenSq < 0.85 || wLenSq > 1.15) return false;
    const xLenSq = m[0] * m[0] + m[4] * m[4] + m[8] * m[8];
    const yLenSq = m[1] * m[1] + m[5] * m[5] + m[9] * m[9];
    if (xLenSq < 0.05 || xLenSq > 100.0 || yLenSq < 0.05 || yLenSq > 100.0) return false;
    return true;
  }

  function readMatAt(nativeCam, off) {
    try {
      const p = nativeCam.add(off);
      const m = state.matBuf;
      for (let i = 0; i < 16; i++) m[i] = p.add(i * 4).readFloat();
      return looksLikeViewProj(m) ? m : null;
    } catch (e) { return null; }
  }

  function readCameraMatrix(camPtr) {
    const nativeCam = rdPtr(camPtr, OFF.cachedPtr);
    if (!nativeCam) return null;

    if (state.matOffset > 0) {
      const m = readMatAt(nativeCam, state.matOffset);
      if (m) return m;
      state.matOffset = 0;
    }

    // Unity 5.6 / 2018 / 2019 ARM64 Camera::m_WorldToClipMatrix candidates
    const cands = [0xBC, 0xDC, 0xCC, 0xEC, 0x100, 0x2E4, 0x30C];
    for (let i = 0; i < cands.length; i++) {
      const m = readMatAt(nativeCam, cands[i]);
      if (m) { state.matOffset = cands[i]; return m; }
    }
    for (let off = 0x80; off <= 0x380; off += 4) {
      const m = readMatAt(nativeCam, off);
      if (m) { state.matOffset = off; return m; }
    }
    return null;
  }

  function projectMatrix(m, pos, W, H) {
    const x = pos[0], y = pos[1], z = pos[2];
    const clipX = x * m[0] + y * m[4] + z * m[8]  + m[12];
    const clipY = x * m[1] + y * m[5] + z * m[9]  + m[13];
    const clipW = x * m[3] + y * m[7] + z * m[11] + m[15];
    if (!isFinite(clipW) || clipW <= 0.1) return null;
    const invW = 1.0 / clipW;
    return [
      (W * 0.5) * (1.0 + clipX * invW),
      (H * 0.5) * (1.0 - clipY * invW),
      clipW
    ];
  }

  function getActiveCamera() {
    if (state.playerCamObj) {
      const c = callP(R.curCam, state.playerCamObj);
      if (c && rdPtr(c, OFF.cachedPtr)) return c;
    }
    const wc = callP(R.worldCamFn, null);
    if (wc && rdPtr(wc, OFF.cachedPtr)) return wc;
    if (state.capturedCam && (Date.now() - state.capturedCamAt < 10000) && rdPtr(state.capturedCam, OFF.cachedPtr)) {
      return state.capturedCam;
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

  function getPawnPosition(pawn) {
    let tf = rdPtr(pawn, OFF.pawnTf);
    if (!tf || !rdPtr(tf, OFF.cachedPtr)) {
      tf = callP(R.compTf, pawn);
    }
    if (!tf || !rdPtr(tf, OFF.cachedPtr)) return null;
    return callV3(R.tfPos, tf);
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

      const camPtr = getActiveCamera();
      if (!camPtr) {
        state.bridge.begin(0, 0);
        state.bridge.commit();
        state.bridge.diag(state.ticks, state.registry.size, 0, 0);
        return;
      }

      const viewProj = readCameraMatrix(camPtr);
      if (!viewProj) {
        state.bridge.begin(0, 0);
        state.bridge.commit();
        state.bridge.diag(state.ticks, state.registry.size, 99, 0); // 99 = cam found, matrix offset not matched
        return;
      }

      // Camera world position (for distance + skipping local player < 1.5m)
      const camTf = callP(R.compTf, camPtr);
      const camPos = (camTf && rdPtr(camTf, OFF.cachedPtr)) ? callV3(R.tfPos, camTf) : null;

      // Pass 1: infer local camp from pawn closest to camera (< 2.0m)
      let localCamp = -1;
      if (camPos) {
        for (const e of state.registry.values()) {
          const pos = getPawnPosition(e.p);
          if (!pos) continue;
          const dx = pos[0] - camPos[0], dy = pos[1] - camPos[1], dz = pos[2] - camPos[2];
          if (dx * dx + dy * dy + dz * dz < 4.0) {
            const info = rdPtr(e.p, OFF.pawnInfo);
            if (info) {
              const c = rdS32(info, OFF.infoCamp);
              if (c !== null) localCamp = c;
            }
            break;
          }
        }
      }

      const items = [];
      for (const e of state.registry.values()) {
        const p = e.p;
        if (rdU8(p, OFF.pawnAlive) === 0) continue;

        const info = rdPtr(p, OFF.pawnInfo);
        const camp = info ? rdS32(info, OFF.infoCamp) : null;
        if (localCamp !== -1 && camp !== null && camp === localCamp) continue;

        const feet = getPawnPosition(p);
        if (!feet) continue;
        if (feet[0] === 0 && feet[1] === 0 && feet[2] === 0) continue;

        let dist = 0;
        if (camPos) {
          const dx = feet[0] - camPos[0], dy = feet[1] - camPos[1], dz = feet[2] - camPos[2];
          dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
          if (dist < 1.8 || dist > CFG.maxDist) continue;
        }

        const head = [feet[0], feet[1] + 1.65, feet[2]];
        const feetS = projectMatrix(viewProj, feet, CFG.W, CFG.H);
        const headS = projectMatrix(viewProj, head, CFG.W, CFG.H);
        if (!feetS || !headS) continue;

        items.push({
          headX: headS[0], headY: headS[1],
          feetX: feetS[0], feetY: feetS[1],
          dist: dist,
          camp: (camp !== null ? camp : 0) >>> 0
        });
      }

      items.sort(function (a, b) { return a.dist - b.dist; });
      if (items.length > CFG.maxBoxes) items.length = CFG.maxBoxes;

      state.bridge.begin(items.length, 0);
      state.bridge.nameBuf.writeUtf8String('Enemy');
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        state.bridge.push(it.headX, it.headY, it.feetX, it.feetY, it.dist, 100.0, 100.0, it.camp, 0, state.bridge.nameBuf);
      }
      state.bridge.commit();
      state.bridge.diag(state.ticks, state.registry.size, 1000 + state.matOffset, items.length);
    } catch (e) {
    } finally {
      state.inScan = false;
    }
  }

  function installHooks() {
    // Only 3 lightweight PLAIN hooks -> zero 10-second GC lag!
    try {
      Interceptor.attach(addr(R.pawnTick), {
        onEnter: function (args) {
          const p = args[0];
          if (!p || p.isNull()) return;
          const k = p.toString();
          const now = Date.now();
          const e = state.registry.get(k);
          if (e) { e.seen = now; }
          else if (state.registry.size < CFG.maxPawns) { state.registry.set(k, { p: p, seen: now }); }
          state.ticks = (state.ticks + 1) & 0x7fffffff;
          scanOnMainThread();
        }
      });
    } catch (e) {}

    try {
      Interceptor.attach(addr(R.camLateUpdate), {
        onEnter: function (args) {
          if (args[0] && !args[0].isNull()) state.playerCamObj = args[0];
        },
        onLeave: function () { scanOnMainThread(); }
      });
    } catch (e) {}

    try {
      Interceptor.attach(addr(R.camSetFov), {
        onEnter: function (args) {
          if (!state.inScan && args[0] && !args[0].isNull() && rdPtr(args[0], OFF.cachedPtr)) {
            state.capturedCam = args[0];
            state.capturedCamAt = Date.now();
          }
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
