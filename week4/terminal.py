"""Terminal client. Commands: /verify /status /bb84 /eve /quit"""
import argparse
import threading
import time
import unicodedata

from bb84 import run_bb84
from session import add_arguments, connect


def clean(text):
    # Strip control characters so a peer cannot inject terminal escape codes.
    return "".join(c for c in text if unicodedata.category(c)[0] != "C")


def show(session):
    seen = 0
    while True:
        while seen < len(session.events):
            e = session.events[seen]
            seen += 1
            wire = f"   [wire: {e['wire'][:24]}...]" if e["wire"] else ""
            print(f"{e['t']} {e['kind']:>6}: {clean(e['text'])}{wire}", flush=True)
        time.sleep(0.2)


def main():
    ap = argparse.ArgumentParser()
    add_arguments(ap)
    session = connect(ap.parse_args())
    threading.Thread(target=show, args=(session,), daemon=True).start()
    print(__doc__)
    try:
        while (line := input()) != "/quit":
            if line == "/verify":
                session.confirm()
                print("status:", session.status)
            elif line == "/status":
                print("status:", session.status, "| safety number:", session.safety)
            elif line in ("/bb84", "/eve"):
                r = run_bb84(eavesdrop=line == "/eve")
                print(f"BB84 simulation: error rate {r['qber']:.1%} -> {r['verdict']}")
            elif line:
                session.send(line)
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    main()
