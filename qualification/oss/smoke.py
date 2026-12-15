"""Check an actual checkpoint through the repository's final-text adapter."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from completion import ALIAS, DIGEST, TAG, answer, call, check_file, prompt

for bad in (None, "", "a"*1501, "<|start|>assistant", "a\0b", "x|>"):
    try:
        prompt(bad)
    except ValueError:
        continue
    raise AssertionError("invalid envelope accepted")

if __name__ == "__main__" and len(sys.argv) == 3:
    binary, path = sys.argv[1:]
    check_file(path)
    env = dict(os.environ, LD_LIBRARY_PATH=str(Path(binary).parent.resolve()))
    print("PLATFORM", platform.machine(), "CHECKPOINT", DIGEST, "BUILD", TAG, flush=True)
    server = subprocess.Popen([binary, "-m", path, "--host", "127.0.0.1", "--port", "8031",
                               "-t", "3", "-c", "2048", "-np", "1", "-ngl", "0",
                               "--no-webui", "--alias", ALIAS], env=env)
    try:
        for _ in range(120):
            if server.poll() is not None:
                raise RuntimeError("server exited")
            try:
                if call("health").get("status") == "ok":
                    break
            except OSError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("server failed to start")
        for q, expected in [("What is 18 + 24? Answer with the number only.", "42"),
                            ("What is the capital of France? Reply with one word.", "Paris")]:
            t = time.monotonic()
            result = answer(q, 32)
            if result["text"].strip(" .*") != expected:
                raise AssertionError("unexpected final answer")
            print("CHECKED_ANSWER", json.dumps({**result, "seconds": round(time.monotonic()-t, 3)}), flush=True)
        print("GATEWAY_INTEGRATION_OK", flush=True)
    finally:
        server.terminate()
        try:
            server.wait(8)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
