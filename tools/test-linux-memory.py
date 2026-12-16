"""Probe only our two disposable children. No process memory is read."""
import json
import os
from pathlib import Path
import resource
import select
import subprocess
import sys
import tempfile
import time


def protected(child, require_lock):
    process = Path("/proc") / str(child.pid)
    if resource.prlimit(child.pid, resource.RLIMIT_CORE) != (0, 0):
        raise RuntimeError("core dumps are not disabled")
    if require_lock:
        status = (process / "status").read_text().splitlines()
        locked = next(line for line in status if line.startswith("VmLck:"))
        if int(locked.split()[1]) < 64:
            raise RuntimeError("secret pages are not locked")
    try:
        with (process / "mem").open("rb"):
            raise RuntimeError("same-user parent could open process memory")
    except PermissionError:
        pass
    if child.poll() is not None:
        raise RuntimeError("child exited during the memory test")


def main():
    if os.geteuid() == 0:
        raise SystemExit("Run the memory check as an unprivileged user")
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug").resolve()
    desktop = folder / "vault-desktop"
    with tempfile.TemporaryDirectory() as temp:
        env = dict(HOME=temp, XDG_RUNTIME_DIR=temp, VAULT_HOME=temp + "/state",
                   VAULT_TEST_CREDENTIALS=temp + "/credentials", PATH="/usr/bin:/bin")
        with subprocess.Popen([folder / "vault-mcp"], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as mcp:
            try:
                mcp.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
                mcp.stdin.flush()
                if not select.select([mcp.stdout], [], [], 8)[0] or json.loads(mcp.stdout.readline())["result"] != {}:
                    raise RuntimeError("MCP did not become ready")
                protected(mcp, False)
            finally:
                mcp.kill()
        # The normal lock command works without a display. With mlock denied the same
        # binary must refuse startup before it can reach any vault or user interface.
        subprocess.run([desktop, "--lock"], env=env, check=True, timeout=10)
        limited = subprocess.run(["prlimit", "--memlock=0:0", "--", desktop, "--lock"],
                                 env=env, capture_output=True, timeout=10)
        if limited.returncode == 0 or b"locked memory limit" not in limited.stderr:
            raise RuntimeError("missing fail-closed behavior at a zero locked memory limit")
        if os.getenv("VAULT_TEST_XVFB") != "1":
            raise SystemExit("Use a disposable Xvfb display")
        env.update(DISPLAY=os.environ["DISPLAY"], XAUTHORITY=os.environ["XAUTHORITY"],
                   SLINT_BACKEND="winit-software")
        with subprocess.Popen([desktop], env=env, stdin=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 10
                while not any((Path(temp) / "vault").glob("show-*.sock")):
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("desktop did not start")
                    time.sleep(.05)
                protected(child, True)
            finally:
                child.kill()
    print("Desktop and MCP denied opening memory. Core limits, memory locking and refusal checked.")


if __name__ == "__main__":
    main()
