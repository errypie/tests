#!/usr/bin/env python3
"""Проверка входа в `gigacode --acp` (26.11.x) так, как это делает десктоп-приложение.

Что выяснено из кода gigacode 26.11.141 (lib/chunks):
  * любой запуск с --acp = «managed»-режим: собственный вход CLI ОТКЛЮЧЁН
    ("standalone auth disabled; credentials arrive via ACP _meta / session/updateCredentials");
  * session/new вызывает applyDesktopCredentials(params._meta), затем ensureAuthenticated,
    который ЖДЁТ учётные данные до 300 с (отсюда наш «таймаут 60 с» без ответа);
  * агент принимает в _meta запроса session/new (и session/load, session/resume):
        {"credentials": {"accessToken": "...", "config": {...}, "pluginVersion": "26.11.164"}}
      или {"accessToken": "...", "config": {...}}            (поля прямо в _meta)
      или {"encryptedCredentials": "iv.tag.data"}             (нужен env *ACP_ENC_KEY)
  * accessToken — печатные ASCII без пробелов; config — JSON-документ конфигурации бэкенда
    (chat.url, chat.models, infra, features …), тот, что отдаёт config-эндпоинт (bin/configUrl.txt);
  * агент шлёт клиенту УВЕДОМЛЕНИЕ session/requestCredentialsRefresh (в т.ч. ещё до чтения
    _meta из session/new), клиент отвечает УВЕДОМЛЕНИЕМ (без id!) session/updateCredentials
    с {accessToken, config, pluginVersion}; запросом агент его не принимает (Method not found).
    Поэтому скрипт публикует учётные данные сразу после initialize, как десктоп;
  * device_id агент держит сам (свой deviceStore), передавать его не нужно.

Скрипт: берёт токен (и config, если есть) из ~/.gigacode-desktop/*.json, при необходимости
скачивает config с config-эндпоинта, запускает gigacode --acp и проходит
initialize → session/new(_meta.credentials) → session/prompt. Токен на экран не выводится.

  python3 acp_desktop_auth.py
  python3 acp_desktop_auth.py --creds-file ~/.gigacode-desktop/<файл>.json --token-key accessToken
  python3 acp_desktop_auth.py --config-url https://<корп-хост>/api/v2/config
  python3 acp_desktop_auth.py --config-file config.json     # config, сохранённый заранее
  python3 acp_desktop_auth.py --shape direct               # поля прямо в _meta
"""
import argparse
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

T0 = time.time()
SECRETS = []


def mask(text):
    text = str(text)
    for s in SECRETS:
        if s and len(s) >= 6:
            text = text.replace(s, "***(len {})".format(len(s)))
    return text


def log(tag, text):
    print("[{:6.1f}] {} {}".format(time.time() - T0, tag, mask(text)))
    sys.stdout.flush()


def walk(obj, path=""):
    """Все (путь, значение) во вложенном JSON."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, path + "." + k if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, "{}[{}]".format(path, i))
    else:
        yield path, obj


def get_path(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def describe(obj, depth=0, maxdepth=2):
    if isinstance(obj, dict):
        if depth >= maxdepth:
            return "{{…{} ключей}}".format(len(obj))
        return "{" + ", ".join("{}: {}".format(k, describe(v, depth + 1, maxdepth)) for k, v in obj.items()) + "}"
    if isinstance(obj, list):
        return "[{} эл.]".format(len(obj))
    if isinstance(obj, str):
        return "str({})".format(len(obj))
    return type(obj).__name__


# ---------------------------------------------------------------- учётные данные
def load_desktop_creds(a):
    files = [os.path.expanduser(a.creds_file)] if a.creds_file else \
        sorted(glob.glob(os.path.expanduser("~/.gigacode-desktop/**/*.json"), recursive=True))
    if not files:
        sys.exit("Нет json в ~/.gigacode-desktop (укажите --creds-file)")
    best = None
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        print("  {}: {}".format(f, describe(data)))
        if a.token_key:
            tok = get_path(data, a.token_key)
            if isinstance(tok, str):
                best = (f, data, a.token_key, tok)
            continue
        for p, v in walk(data):
            leaf = p.split(".")[-1].lower()
            if isinstance(v, str) and leaf in ("accesstoken", "access_token", "token", "jwt", "bearer") and len(v) > 16:
                if best is None or leaf.startswith("access"):
                    best = (f, data, p, v)
    if not best:
        sys.exit("Не нашёл токен. Укажите --creds-file и --token-key (путь через точку, напр. auth.accessToken)")
    f, data, key, tok = best
    SECRETS.append(tok)
    print("  токен: файл={} ключ={} длина={}".format(f, key, len(tok)))
    cfg = None
    if isinstance(data, dict):
        for p, v in [(k, data[k]) for k in data] + list(walk_dicts(data)):
            if p.split(".")[-1].lower() in ("config", "backendconfig", "backend_config") and isinstance(v, dict):
                cfg = v
                print("  config найден в файле: ключ={} -> {}".format(p, describe(v, maxdepth=1)))
                break
    for p, v in walk(data):
        if isinstance(v, str) and len(v) >= 6 and any(w in p.lower() for w in ("token", "secret", "device", "key")):
            SECRETS.append(v)
    return tok, cfg


def walk_dicts(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = path + "." + k if path else k
            if isinstance(v, dict):
                yield p, v
                yield from walk_dicts(v, p)


def find_config_urls(cmd0):
    urls = []
    cands = []
    exe = shutil.which(cmd0) or cmd0
    real = os.path.realpath(exe)
    # шим ~/.local/bin/gigacode -> ~/.local/opt/gigacode-cli/<ver>/bin/gigacode
    try:
        with open(exe, encoding="utf-8", errors="replace") as fh:
            head = fh.read(2000)
        if "GIGACODE_CLI_ROOT=" in head:
            root = head.split("GIGACODE_CLI_ROOT='")[1].split("'")[0]
            ver = open(os.path.join(root, "current-version.txt")).read().strip()
            cands.append(os.path.join(root, ver, "bin", "configUrl.txt"))
    except (OSError, IndexError):
        pass
    d = os.path.dirname(real)
    for _ in range(4):
        cands += [os.path.join(d, "configUrl.txt"), os.path.join(d, "bin", "configUrl.txt")]
        d = os.path.dirname(d)
    cands += glob.glob("/opt/*iga*/**/configUrl.txt", recursive=True) + \
        glob.glob("/usr/lib/*iga*/**/configUrl.txt", recursive=True) + \
        glob.glob(os.path.expanduser("~/.local/opt/gigacode-cli/*/bin/configUrl.txt"))
    for c in dict.fromkeys(cands):
        if os.path.isfile(c):
            u = open(c, encoding="utf-8").read().strip()
            print("  configUrl.txt: {} -> {}".format(c, u))
            urls.append(u)
    return list(dict.fromkeys(urls))


def fetch_config(url, token, insecure):
    import ssl
    ctx = ssl._create_unverified_context() if insecure else None
    headers_variants = [
        {"Authorization": "Bearer " + token, "Accept": "application/json"},
        {"Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": "GigaCode/26.11.164 (linux; x64)"},
    ]
    for h in headers_variants:
        req = urllib.request.Request(url, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                body = r.read().decode("utf-8", "replace")
            data = json.loads(body)
            print("  GET {} -> 200, {}".format(url, describe(data, maxdepth=1)))
            if isinstance(data, dict) and ("chat" in data or "infra" in data):
                return data
            if isinstance(data, dict):
                for k in ("config", "data", "result"):
                    if isinstance(data.get(k), dict) and ("chat" in data[k] or "infra" in data[k]):
                        return data[k]
            print("  (ответ не похож на config: нет chat/infra)")
        except urllib.error.HTTPError as e:
            print("  GET {} -> HTTP {} {}".format(url, e.code, mask(e.read()[:300])))
        except Exception as e:  # noqa: BLE001
            print("  GET {} -> {!r}".format(url, e))
    return None


# ---------------------------------------------------------------- ACP
class Agent:
    def __init__(self, cmd, cwd, env):
        self.p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, start_new_session=True)
        self.replies, self.cond, self.nid = {}, threading.Condition(), 0
        self.on_request = None
        self.answer = []
        threading.Thread(target=self._out, daemon=True).start()
        threading.Thread(target=self._err, daemon=True).start()

    def send(self, msg, quiet=False):
        line = json.dumps(msg, ensure_ascii=False)
        shown = mask(line)  # маскируем ДО обрезки, иначе кусок токена попадёт на экран
        log(">>", shown if not quiet else shown[:200] + "…")
        self.p.stdin.write((line + "\n").encode())
        self.p.stdin.flush()

    def _out(self):
        for raw in self.p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                m = json.loads(line)
            except ValueError:
                log("<<", "(не JSON) " + line)
                continue
            if m.get("method") == "session/update":
                u = (m.get("params") or {}).get("update") or {}
                c = u.get("content")
                if u.get("sessionUpdate") == "agent_message_chunk" and isinstance(c, dict):
                    self.answer.append(c.get("text", ""))
                log("<<", "update {} {}".format(u.get("sessionUpdate"), (c or {}).get("text", "")[:120] if isinstance(c, dict) else ""))
                continue
            log("<<", line[:3000])
            if "method" in m:
                threading.Thread(target=self._req, args=(m,), daemon=True).start()
            elif "id" in m:
                with self.cond:
                    self.replies[m["id"]] = m
                    self.cond.notify_all()

    def _err(self):
        for raw in self.p.stderr:
            log("!!", raw.decode("utf-8", "replace").rstrip())

    def _req(self, m):
        if self.on_request:
            self.on_request(m)
        elif "id" in m:
            self.send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not supported"}})

    def call(self, method, params, timeout, quiet=False):
        self.nid += 1
        rid = self.nid
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, quiet=quiet)
        end = time.time() + timeout
        with self.cond:
            while rid not in self.replies and time.time() < end and self.p.poll() is None:
                self.cond.wait(0.5)
        r = self.replies.get(rid)
        if r is None:
            return None, {"message": "нет ответа за {} с (агент жив: {})".format(timeout, self.p.poll() is None)}
        return r.get("result"), r.get("error")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmd", default=os.environ.get("GIGACODE_CMD", "gigacode"))
    ap.add_argument("--extra", default="", help="доп. аргументы после --acp")
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--creds-file")
    ap.add_argument("--token-key", help="путь к токену в json, напр. accessToken или auth.access_token")
    ap.add_argument("--config-file", help="готовый config бэкенда (json)")
    ap.add_argument("--config-url", action="append", default=[], help="config-эндпоинт (можно несколько)")
    ap.add_argument("--insecure", action="store_true", help="не проверять TLS при скачивании config")
    ap.add_argument("--plugin-version", default=None, help="pluginVersion, напр. 26.11.164 (версия десктопа)")
    ap.add_argument("--shape", choices=["credentials", "direct"], default="credentials")
    ap.add_argument("--prompt", default="Ответь одним словом: ok")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--save-config", help="сохранить полученный config в файл (без токена)")
    ap.add_argument("--no-preload", action="store_true",
                    help="не слать session/updateCredentials до session/new (только _meta + ответ на refresh)")
    a = ap.parse_args()

    print("== 1. Учётные данные десктопа")
    token, cfg = load_desktop_creds(a)

    print("== 2. config бэкенда")
    if a.config_file:
        cfg = json.load(open(os.path.expanduser(a.config_file), encoding="utf-8"))
        print("  из файла {}: {}".format(a.config_file, describe(cfg, maxdepth=1)))
    if cfg is None:
        urls = a.config_url or find_config_urls(shlex.split(a.cmd)[0])
        if not urls:
            print("  configUrl.txt не найден; пробую публичный https://gigacode.ru/api/v2/config")
            urls = ["https://gigacode.ru/api/v2/config"]
        for u in urls:
            cfg = fetch_config(u, token, a.insecure)
            if cfg:
                break
    if cfg is None:
        print("  !!! config не получен. Без него агент отвергнет credentials (strict config parser).")
        print("      Варианты: --config-url <корп-URL>, --insecure, или достаньте config из перехвата")
        print("      трафика десктопа (acp_sniff.sh: _meta.credentials.config в session/new).")
        print("      Продолжаю с пустым config, чтобы увидеть ответ агента.")
        cfg = {}
    elif a.save_config:
        with open(a.save_config, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
        print("  config сохранён в {}".format(a.save_config))
    if isinstance(cfg, dict):
        models = [m.get("model") for m in (cfg.get("chat") or {}).get("models", []) if isinstance(m, dict)]
        print("  chat.url={} модели={}".format((cfg.get("chat") or {}).get("url"), models[:10]))

    creds = {"accessToken": token, "config": cfg}
    if a.plugin_version:
        creds["pluginVersion"] = a.plugin_version
    meta = {"credentials": creds} if a.shape == "credentials" else dict(creds)

    print("== 3. gigacode --acp")
    cmd = shlex.split(a.cmd) + ["--acp"] + shlex.split(a.extra)
    env = dict(os.environ, NO_COLOR="1")
    log("##", "команда: {}".format(cmd))
    ag = Agent(cmd, a.cwd, env)

    def on_request(m):
        meth = m.get("method")
        if meth == "session/requestCredentialsRefresh":
            # агент обрабатывает session/updateCredentials ТОЛЬКО как уведомление (extNotification)
            log("##", "агент просит учётные данные → уведомление session/updateCredentials")
            ag.send({"jsonrpc": "2.0", "method": "session/updateCredentials", "params": creds}, quiet=True)
            if "id" in m:
                ag.send({"jsonrpc": "2.0", "id": m["id"], "result": {}})
        elif meth == "session/request_permission":
            opts = (m.get("params") or {}).get("options") or []
            rej = next((o for o in opts if str(o.get("kind", "")).startswith("reject")), None)
            res = {"outcome": {"outcome": "selected", "optionId": rej["optionId"]}} if rej else {"outcome": {"outcome": "cancelled"}}
            ag.send({"jsonrpc": "2.0", "id": m["id"], "result": res})
        elif "id" in m:
            ag.send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not supported: " + meth}})
    ag.on_request = on_request

    init, err = ag.call("initialize", {"protocolVersion": 1, "clientInfo": {"name": "gigacode-serve", "version": "1"},
                                       "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False},
                                                              "terminal": False}}, 60)
    if err:
        log("XX", "initialize: {}".format(err))
        return 2
    log("##", "authMethods={}".format(init.get("authMethods")))
    # Агент запрашивает учётные данные ещё при подготовке сессии — раньше, чем читает _meta
    # из session/new, — поэтому публикуем их заранее, как десктоп.
    if not a.no_preload:
        log("##", "публикую учётные данные заранее: уведомление session/updateCredentials")
        ag.send({"jsonrpc": "2.0", "method": "session/updateCredentials", "params": creds}, quiet=True)
        time.sleep(1)

    s, err = ag.call("session/new", {"cwd": a.cwd, "mcpServers": [], "_meta": meta}, a.timeout, quiet=True)
    if err:
        log("XX", "session/new: {}".format(json.dumps(err, ensure_ascii=False)))
        print("\nИТОГ: НЕ ПРОШЛО на session/new. Смотрите ошибку выше и лог агента:")
        print("  find ~/.gigacode -name 'acp-desktop.log' -newermt '-10 min' | xargs tail -50")
        ag.p.kill()
        return 3
    sid = s.get("sessionId")
    log("##", "session/new OK sessionId={} модели={}".format(sid, [m.get("modelId") for m in ((s.get("models") or {}).get("availableModels") or [])][:8]))

    r, err = ag.call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": a.prompt}]}, 300)
    ans = "".join(ag.answer).strip()
    if err:
        log("XX", "session/prompt: {}".format(json.dumps(err, ensure_ascii=False)))
        print("\nИТОГ: сессия создаётся, но ход отклонён (см. выше)")
        code = 4
    else:
        print("\nИТОГ: РАБОТАЕТ. stopReason={} ответ={!r}".format((r or {}).get("stopReason"), ans[:200]))
        print("shape={} — так и надо передавать в gigacode-serve".format(a.shape))
        code = 0
    try:
        ag.p.stdin.close()
        ag.p.wait(5)
    except Exception:  # noqa: BLE001
        ag.p.kill()
    return code


if __name__ == "__main__":
    sys.exit(main())
