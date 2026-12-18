'use strict';
// Frida Gum agent. Injected into an already-running process by attach.py.
//
// It loads the in-process guard runtime (libguard.so / Wasmtime) and REPLACES
// the vulnerable function so that:
//   - the guard decides ALLOW/DENY from the real arguments, locally, no network
//   - DENY  -> the original body never runs; a safe error value is returned
//   - ALLOW -> the original function runs normally
//
// Interceptor.replace (not .attach) is used because we must be able to PREVENT
// the original body from executing, not merely observe it.

let installed = false;
let heldCallback = null; // keep a reference so the NativeCallback is not GC'd

// Resolve a function by name across Frida versions: global exports first, then
// the full symbol table (Go c-shared exports and non-exported C symbols).
function resolveSymbol(name) {
  if (typeof Module.findGlobalExportByName === 'function') {
    const p = Module.findGlobalExportByName(name); // Frida 17+
    if (p && !p.isNull()) return p;
  }
  if (typeof Module.findExportByName === 'function') {
    const p = Module.findExportByName(null, name); // legacy
    if (p && !p.isNull()) return p;
  }
  try {
    const f = DebugSymbol.getFunctionByName(name); // throws if missing
    if (f && !f.isNull()) return f;
  } catch (e) { /* fall through */ }
  const s = DebugSymbol.fromName(name);
  if (s && s.address && !s.address.isNull()) return s.address;
  throw new Error('symbol not found: ' + name);
}

function install(opts) {
  if (installed) return 'already-installed';
  const { libguardPath, targetSymbol, fnId, retType, denyValue } = opts;
  const denyInt = parseInt(denyValue, 10);
  const denyPtr = ptr(denyValue);

  // 1. Load the guard runtime into the target process.
  Module.load(libguardPath);
  // int guard_eval(uint32 fn_id, const uint8_t* data, uint32 len)
  const guardEval = new NativeFunction(resolveSymbol('guard_eval'),
    'int', ['uint32', 'pointer', 'uint32']);

  // 2. Resolve the vulnerable function in the target.
  const target = resolveSymbol(targetSymbol);

  // 3. Keep a callable handle to the ORIGINAL implementation.
  const orig = new NativeFunction(target, retType, ['pointer', 'uint32']);

  function denyReturn() {
    return retType === 'pointer' ? denyPtr : denyInt;
  }

  // 4. Replace it with the guarded wrapper.
  heldCallback = new NativeCallback(function (buf, lenArg) {
    const len = lenArg >>> 0; // Frida passes a uint32 arg as a JS number
    const verdict = guardEval(fnId, buf, len); // 0 ALLOW, 1 DENY, 2 ERROR
    if (verdict === 1) {
      send({ event: 'DENY', symbol: targetSymbol, len: len });
      return denyReturn(); // original body NOT run
    }
    if (verdict === 2) {
      send({ event: 'ERROR_DENY', symbol: targetSymbol, len: len }); // fail safe
      return denyReturn();
    }
    send({ event: 'ALLOW', symbol: targetSymbol, len: len });
    return orig(buf, lenArg);
  }, retType, ['pointer', 'uint32']);

  Interceptor.replace(target, heldCallback);
  installed = true;
  send({ event: 'INSTALLED', symbol: targetSymbol, address: target.toString() });
  return 'installed';
}

function remove(name) {
  Interceptor.revert(resolveSymbol(name));
  installed = false;
  return 'reverted';
}

rpc.exports = { install: install, remove: remove };
