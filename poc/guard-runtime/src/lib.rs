//! In-process guard runtime, built as `libguard.so`.
//!
//! Frida injects this into the already-running target process and calls
//! `guard_eval` synchronously on the intercepted function's arguments.
//! It embeds Wasmtime and runs the signed `guard.wasm` with a strict sandbox:
//!   - fuel-limited (bounded instructions)
//!   - no WASI, no imports, no host functions, no filesystem, no network
//!   - the WASM module is COMPILED ONCE (cached), only instantiated per call
//!
//! Verdicts returned to Frida: 0 = ALLOW, 1 = DENY, 2 = ERROR.

use once_cell::sync::OnceCell;
use std::panic::{self, AssertUnwindSafe};
use wasmtime::*;

const ALLOW: i32 = 0;
const DENY: i32 = 1;
const ERROR: i32 = 2;

struct Compiled {
    engine: Engine,
    module: Module,
}

static COMPILED: OnceCell<Option<Compiled>> = OnceCell::new();

fn guard_wasm_path() -> String {
    std::env::var("GUARD_WASM").unwrap_or_else(|_| "/opt/guard/guard.wasm".to_string())
}

fn compiled() -> Option<&'static Compiled> {
    COMPILED
        .get_or_init(|| {
            let mut config = Config::new();
            config.consume_fuel(true);
            let engine = Engine::new(&config).ok()?;
            // Compile at install time, not per intercepted call.
            let module = Module::from_file(&engine, guard_wasm_path()).ok()?;
            Some(Compiled { engine, module })
        })
        .as_ref()
}

fn run(fn_id: u32, data: *const u8, len: u32) -> Result<i32> {
    let c = compiled().ok_or_else(|| Error::msg("guard.wasm not loaded"))?;
    let mut store = Store::new(&c.engine, ());
    // Bounded execution: a guard that loops forever traps instead of hanging.
    store.set_fuel(5_000_000)?;

    let instance = Instance::new(&mut store, &c.module, &[])?;
    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| Error::msg("no memory export"))?;
    let input_ptr = instance.get_typed_func::<(), u32>(&mut store, "input_ptr")?;
    let input_cap = instance.get_typed_func::<(), u32>(&mut store, "input_cap")?;
    let evaluate = instance.get_typed_func::<(u32, u32), i32>(&mut store, "evaluate")?;

    let cap = input_cap.call(&mut store, ())?;
    if len > cap {
        return Ok(ERROR);
    }
    let off = input_ptr.call(&mut store, ())? as usize;
    let len_us = len as usize;

    // Copy the intercepted bytes into the guard's sandboxed linear memory.
    // We never hand the WASM a raw host pointer.
    let src = unsafe { std::slice::from_raw_parts(data, len_us) };
    let mem = memory.data_mut(&mut store);
    if off + len_us > mem.len() {
        return Ok(ERROR);
    }
    mem[off..off + len_us].copy_from_slice(src);

    Ok(evaluate.call(&mut store, (fn_id, len))?)
}

/// C ABI entry point Frida calls from `onEnter`.
/// Fails safe: any panic, trap, or load error returns ERROR (never ALLOW).
#[no_mangle]
pub extern "C" fn guard_eval(fn_id: u32, data: *const u8, len: u32) -> i32 {
    if data.is_null() && len != 0 {
        return ERROR;
    }
    let result = panic::catch_unwind(AssertUnwindSafe(|| run(fn_id, data, len)));
    match result {
        Ok(Ok(v)) if v == ALLOW || v == DENY => v,
        Ok(Ok(_)) => ERROR,
        Ok(Err(_)) => ERROR,
        Err(_) => ERROR,
    }
}
