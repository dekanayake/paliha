#!/usr/bin/env python3
"""Frida Core attacher: install a guard on an ALREADY-RUNNING process.

No restart, no image rebuild, no app source change. This is the step that
proves the central claim: a live K8s service process is instrumented in place.

Usage:
  attach.py --pid PID --libguard /opt/guard/libguard.so --agent agent.js \
            --symbol process_payload --fn-id 1 --ret int --deny -1
"""
import argparse
import sys
import frida
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--libguard", required=True)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--symbol", required=True)
    ap.add_argument("--fn-id", type=int, required=True)
    ap.add_argument("--ret", default="int")
    ap.add_argument("--deny", default="-1", help="return value used on DENY")
    ap.add_argument("--oneshot", action="store_true",
                    help="install and exit (for scripted demos)")
    args = ap.parse_args()

    def on_message(message, data):
        if message.get("type") == "send":
            print("[guard]", message["payload"], flush=True)
        else:
            print("[frida]", message, flush=True)

    print(f"[attach] attaching to live pid {args.pid} (no restart)...", flush=True)
    session = frida.attach(args.pid)
    with open(args.agent) as f:
        script = session.create_script(f.read())
    script.on("message", on_message)
    script.load()

    script.exports_sync.install({
        "libguardPath": args.libguard,
        "targetSymbol": args.symbol,
        "fnId": args.fn_id,
        "retType": args.ret,
        "denyValue": args.deny,
    })
    print(f"[attach] guard installed on {args.symbol} in pid {args.pid}", flush=True)

    if args.oneshot:
        # Detach cleanly but leave the replacement in place for the run.
        return
    # Keep the Frida session alive so the hook stays installed. Under
    # `docker exec` (no tty) stdin is EOF immediately, so sleep instead of read.
    print("[attach] holding session (kill to detach)...", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
