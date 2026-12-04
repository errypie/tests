#!/usr/bin/env python3
"""Зонд для `gigacode --acp`: показывает весь обмен JSON-RPC по шагам.

  python3 tools/acp_probe.py                         # initialize + session/new
  python3 tools/acp_probe.py --prompt "скажи привет" # + один запрос
  python3 tools/acp_probe.py --auth <methodId>       # сначала authenticate
  python3 tools/acp_probe.py --auth <id> --auth-meta '{"apiKey": "..."}'
  python3 tools/acp_probe.py --cmd "/путь/к/gigacode" --extra "--approval-mode default"

Всё, что уходит агенту, печатается с ">>", что приходит — с "<<", stderr агента — с "!!".
Только стандартная библиотека.
"""
import argparse
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time

T0 = time.time()


def log(prefix, text):
    sys.stdout.write("[{:6.2f}] {} {}\n".format(time.time() - T0, prefix, text))
    sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", default=os.environ.get("GIGACODE_CMD", "gigacode"))
    ap.add_argument("--extra", default="", help="доп. аргументы после --acp")
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--auth", help="methodId для authenticate (см. authMethods из initialize)")
    ap.add_argument("--auth-meta", help="JSON, уйдёт в params authenticate как есть (слияние)")
    ap.add_argument("--prompt", help="текст для session/prompt")
    ap.add_argument("--fs", action="store_true", help="объявить fs/terminal capabilities = true")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--no-color-env", action="store_true", help="не добавлять NO_COLOR=1")
    a = ap.parse_args()

    cmd = shlex.split(a.cmd) + ["--acp"] + shlex.split(a.extra)
    env = dict(os.environ)
    if not a.no_color_env:
        env.update(NO_COLOR="1", FORCE_COLOR="0")
    log("##", "команда: {}  cwd: {}".format(cmd, a.cwd))
    proc = subprocess.Popen(cmd, cwd=a.cwd, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    replies = {}
    cond = threading.Condition()

    def send(msg):
        line = json.dumps(msg, ensure_ascii=False)
        log(">>", line)
        proc.stdin.write((line + "\n").encode())
        proc.stdin.flush()

    def on_agent_request(msg):
        m = msg["method"]
        p = msg.get("params") or {}
        if m == "session/request_permission":
            opts = p.get("options") or []
            rej = next((o for o in opts if o.get("kind", "").startswith("reject")), None)
            res = {"outcome": {"outcome": "selected", "optionId": rej["optionId"]}} if rej \
                else {"outcome": {"outcome": "cancelled"}}
            send({"jsonrpc": "2.0", "id": msg["id"], "result": res})
        elif m == "fs/read_text_file":
            try:
                with open(p["path"], encoding="utf-8") as f:
                    send({"jsonrpc": "2.0", "id": msg["id"], "result": {"content": f.read()}})
            except OSError as e:
                send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}})
        else:
            send({"jsonrpc": "2.0", "id": msg["id"],
                  "error": {"code": -32601, "message": "probe: not supported " + m}})

    def read_out():
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                log("<<", "(НЕ JSON — агент пишет мусор в stdout!) " + line)
                continue
            # session/update печатаем коротко, остальное — целиком
            if msg.get("method") == "session/update":
                u = (msg.get("params") or {}).get("update") or {}
                c = u.get("content") or {}
                log("<<", "update {}: {}".format(u.get("sessionUpdate"),
                                                 c.get("text", "") if isinstance(c, dict) else json.dumps(u)[:200]))
            else:
                log("<<", line)
            if "method" in msg and "id" in msg:
                threading.Thread(target=on_agent_request, args=(msg,), daemon=True).start()
            elif "id" in msg:
                with cond:
                    replies[msg["id"]] = msg
                    cond.notify_all()
        log("##", "stdout агента закрыт")

    def read_err():
        for raw in proc.stderr:
            log("!!", raw.decode("utf-8", "replace").rstrip("\n"))

    threading.Thread(target=read_out, daemon=True).start()
    threading.Thread(target=read_err, daemon=True).start()

    nid = [0]

    def call(method, params, timeout=a.timeout):
        nid[0] += 1
        rid = nid[0]
        send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + timeout
        with cond:
            while rid not in replies:
                left = deadline - time.time()
                if left <= 0 or proc.poll() is not None:
                    break
                cond.wait(min(left, 0.5))
        r = replies.get(rid)
        if r is None:
            log("XX", "{}: нет ответа (таймаут {}s или процесс умер, код={})".format(method, timeout, proc.poll()))
            return None, {"message": "no reply"}
        if "error" in r:
            log("XX", "{} ОШИБКА: {}".format(method, json.dumps(r["error"], ensure_ascii=False, indent=2)))
            return None, r["error"]
        return r.get("result"), None

    caps = {"fs": {"readTextFile": a.fs, "writeTextFile": False}, "terminal": a.fs}
    init, err = call("initialize", {"protocolVersion": 1, "clientCapabilities": caps,
                                    "clientInfo": {"name": "acp-probe", "version": "0.1"}})
    if err:
        return finish(proc, 2)
    print("\n=== initialize ===")
    print("protocolVersion :", init.get("protocolVersion"))
    print("agentInfo       :", json.dumps(init.get("agentInfo"), ensure_ascii=False))
    print("agentCapabilities:", json.dumps(init.get("agentCapabilities"), ensure_ascii=False))
    print("authMethods     :", json.dumps(init.get("authMethods"), ensure_ascii=False, indent=2))
    other = {k: v for k, v in init.items()
             if k not in ("protocolVersion", "agentInfo", "agentCapabilities", "authMethods")}
    if other:
        print("прочее          :", json.dumps(other, ensure_ascii=False, indent=2))
    print()

    if a.auth:
        params = {"methodId": a.auth}
        if a.auth_meta:
            params.update(json.loads(a.auth_meta))
        _, err = call("authenticate", params)
        if err:
            return finish(proc, 3)

    sess, err = call("session/new", {"cwd": a.cwd, "mcpServers": []})
    if err:
        print("\n>>> session/new отклонён. Смотрите code/message/data выше и authMethods.")
        print(">>> Попробуйте: --auth <id из authMethods>")
        return finish(proc, 4)
    sid = sess.get("sessionId")
    print("\n=== session/new OK: sessionId={} ===".format(sid))
    print("modes :", json.dumps(sess.get("modes"), ensure_ascii=False))
    print("models:", json.dumps(sess.get("models"), ensure_ascii=False))
    print()

    if a.prompt:
        res, err = call("session/prompt", {"sessionId": sid,
                                           "prompt": [{"type": "text", "text": a.prompt}]},
                        timeout=max(a.timeout, 300))
        if err:
            return finish(proc, 5)
        print("\n=== session/prompt: stopReason={} ===".format(res and res.get("stopReason")))
    return finish(proc, 0)


def finish(proc, code):
    try:
        proc.stdin.close()
        proc.wait(timeout=3)
    except Exception:  # noqa: BLE001
        proc.kill()
    time.sleep(0.2)
    log("##", "выход агента: {}, код зонда: {}".format(proc.returncode, code))
    return code


if __name__ == "__main__":
    sys.exit(main())
