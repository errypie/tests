#!/usr/bin/env python3
"""Полная диагностика `gigacode --acp`: проверяет все теории, почему запросы через ACP отклоняются.

Запуск (только стандартная библиотека Python 3.8+):

    python3 acp_diag.py                          # всё, что можно проверить без токена
    python3 acp_diag.py --cmd /путь/к/gigacode   # конкретный бинарь
    GIGACODE_DIAG_TOKEN=... python3 acp_diag.py  # + попробовать передать токен в authenticate
    python3 acp_diag.py --server-dir ~/gigacode  # + проверить сам gigacode-serve
    python3 acp_diag.py --skip-oauth             # не вызывать authenticate для OAuth/браузерных методов

Результат: каталог ~/acp-diag-<время>/ с report.txt (короткие выводы по теориям)
и traffic.log (весь обмен JSON-RPC). Секреты в отчётах маскируются (***), но
просмотрите отчёт перед отправкой.

Теории:
  T1  бинарь: в PATH другой gigacode (его поставило/обновило десктоп-приложение)
  T2  конфиг ~/.gigacode изменён десктоп-приложением (тип входа, истёкший токен)
  T3  переменные окружения: у десктоп-приложения есть то, чего нет у нас
  T4  десктоп-приложение: как оно запускает агента, какие у него логи
  T5  обычный режим (-p) работает → дело именно в ACP
  T6  рукопожатие ACP: initialize / session/new при разных аргументах и capabilities
  T7  авторизация: какие authMethods, какой из них проходит, нужен ли токен в params
  T8  ход session/prompt: отказ может прийти только на запросе к модели
  T9  исходники gigacode: что именно агент ждёт в authenticate и из каких env
  T10 параллельный запуск: второй процесс --acp мешает первому (lock)
  T11 сам gigacode-serve: POST /session через наш сервер
"""
import argparse
import glob
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

IS_WIN = os.name == "nt"
HOME = os.path.expanduser("~")
OUT_DIR = os.path.join(HOME, "acp-diag-" + time.strftime("%Y%m%d-%H%M%S"))
SECRET_KEY_RE = re.compile(r"(token|key|secret|passw|auth|bearer|cookie|credential|session_?id|client_?id)", re.I)
LONG_SECRET_RE = re.compile(r"(?<![A-Za-z0-9/_\-])([A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
                            r"|[A-Za-z0-9+_\-]{40,}={0,2})(?![A-Za-z0-9/])")
BEARER_RE = re.compile(r"(Bearer|Basic)\s+\S+", re.I)

REPORT = []
SUMMARY = []
TRAFFIC = None
TOKEN = os.environ.get("GIGACODE_DIAG_TOKEN")


# ---------------------------------------------------------------- вывод и маскировка
def redact(text):
    if text is None:
        return text
    text = str(text)
    if TOKEN and len(TOKEN) >= 6:
        text = text.replace(TOKEN, "***DIAG_TOKEN***")
    text = BEARER_RE.sub(lambda m: m.group(1) + " ***", text)
    # "someToken": "value"  /  SOME_KEY=value
    text = re.sub(r'("[^"]*(?:token|key|secret|passw|bearer|cookie|credential)[^"]*"\s*:\s*)"([^"]{4,})"',
                  lambda m: m.group(1) + '"***(len {})"'.format(len(m.group(2))), text, flags=re.I)
    text = re.sub(r"\b([A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSW|AUTH|COOKIE|CREDENTIAL)[A-Z0-9_]*)=(\S+)",
                  lambda m: m.group(1) + "=***(len {})".format(len(m.group(2))), text)
    text = LONG_SECRET_RE.sub(lambda m: "***(len {})".format(len(m.group(1))), text)
    return text


def out(line=""):
    line = redact(line)
    print(line)
    sys.stdout.flush()
    REPORT.append(line)


def section(title):
    out("")
    out("=" * 78)
    out(title)
    out("=" * 78)


def verdict(theory, status, text):
    """status: OK / FAIL / WARN / INFO / SKIP"""
    out("  --> [{}] {}: {}".format(status, theory, text))
    SUMMARY.append((theory, status, text))


def traffic(tag, text):
    if TRAFFIC:
        TRAFFIC.write("[{}] {} {}\n".format(time.strftime("%H:%M:%S"), tag, redact(text)))
        TRAFFIC.flush()


def run(cmd, timeout=30, env=None, cwd=None, input_text=None):
    """Запустить команду, вернуть (код, stdout+stderr). Никогда не бросает."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, cwd=cwd,
                           input=input_text.encode() if input_text else None, shell=isinstance(cmd, str))
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        txt = ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
        return "timeout", txt
    except Exception as e:  # noqa: BLE001
        return "error", repr(e)


def tail(text, n=25):
    lines = (text or "").strip().splitlines()
    return "\n".join("      " + l for l in lines[-n:])


# ---------------------------------------------------------------- ACP-клиент
class Acp:
    def __init__(self, cmd, cwd, env=None, label=""):
        self.label = label
        self.cmd = cmd
        self.replies = {}
        self.cond = threading.Condition()
        self.stderr = []
        self.garbage = []
        self.updates = []
        self.agent_requests = []
        self.nid = 0
        kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if IS_WIN else {"start_new_session": True}
        traffic("##", "{} запуск: {} (cwd={})".format(label, cmd, cwd))
        self.proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, **kw)
        threading.Thread(target=self._read_out, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def send(self, msg):
        line = json.dumps(msg, ensure_ascii=False)
        traffic(">> " + self.label, line)
        try:
            self.proc.stdin.write((line + "\n").encode())
            self.proc.stdin.flush()
        except (OSError, ValueError) as e:
            traffic("XX " + self.label, "запись не удалась: {!r}".format(e))

    def _read_out(self):
        for raw in self.proc.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self.garbage.append(line)
                traffic("<< " + self.label, "(НЕ JSON) " + line)
                continue
            traffic("<< " + self.label, line[:4000])
            if "method" in msg and "id" in msg:
                self.agent_requests.append(msg)
                threading.Thread(target=self._answer, args=(msg,), daemon=True).start()
            elif "method" in msg:
                self.updates.append(msg)
            elif "id" in msg:
                with self.cond:
                    self.replies[msg["id"]] = msg
                    self.cond.notify_all()
        with self.cond:
            self.cond.notify_all()

    def _read_err(self):
        for raw in self.proc.stderr:
            t = raw.decode("utf-8", "replace")
            self.stderr.append(t)
            traffic("!! " + self.label, t.rstrip())

    def _answer(self, msg):
        m, p = msg["method"], msg.get("params") or {}
        if m == "session/request_permission":
            opts = p.get("options") or []
            rej = next((o for o in opts if str(o.get("kind", "")).startswith("reject")), None)
            res = {"outcome": {"outcome": "selected", "optionId": rej["optionId"]}} if rej \
                else {"outcome": {"outcome": "cancelled"}}
            self.send({"jsonrpc": "2.0", "id": msg["id"], "result": res})
        else:
            self.send({"jsonrpc": "2.0", "id": msg["id"],
                       "error": {"code": -32601, "message": "diag: not supported " + m}})

    def call(self, method, params, timeout=60):
        self.nid += 1
        rid = self.nid
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        end = time.time() + timeout
        with self.cond:
            while rid not in self.replies and time.time() < end and self.proc.poll() is None:
                self.cond.wait(0.3)
        r = self.replies.get(rid)
        if r is None:
            why = "процесс завершился, код {}".format(self.proc.poll()) if self.proc.poll() is not None \
                else "таймаут {} с".format(timeout)
            return None, {"code": None, "message": "нет ответа: " + why}
        if "error" in r:
            return None, r["error"] or {"message": "пустая ошибка"}
        return r.get("result") or {}, None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            try:
                if not IS_WIN:
                    os.killpg(self.proc.pid, 9)
                else:
                    self.proc.kill()
            except Exception:  # noqa: BLE001
                pass

    def stderr_tail(self, n=15):
        return tail("".join(self.stderr), n)


def err_str(e):
    if not e:
        return ""
    s = "code={} message={}".format(e.get("code"), e.get("message"))
    if e.get("data") is not None:
        s += " data=" + json.dumps(e.get("data"), ensure_ascii=False)[:800]
    return s


def is_auth_error(e):
    s = json.dumps(e or {}, ensure_ascii=False).lower()
    return (e or {}).get("code") == -32000 or any(w in s for w in
                                                    ("auth", "401", "403", "token", "login", "unauthor", "credential"))


# ---------------------------------------------------------------- теории
def t1_binary(args):
    section("T1. Какой gigacode запускается")
    found = []
    if IS_WIN:
        _, o = run("where gigacode")
        found = [l.strip() for l in o.splitlines() if l.strip()]
    else:
        _, o = run("which -a gigacode 2>/dev/null")
        found = [l.strip() for l in o.splitlines() if l.strip()]
    out("  Все gigacode в PATH: {}".format(found or "НЕТ"))
    base = shlex.split(args.cmd, posix=not IS_WIN)
    resolved = shutil.which(base[0]) or base[0]
    out("  Используется (--cmd): {} -> {}".format(args.cmd, resolved))
    info = {}
    for path in dict.fromkeys(found + [resolved]):
        real = os.path.realpath(path)
        try:
            mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(real)))
        except OSError:
            mtime = "?"
        code, ver = run([path, "--version"], timeout=30)
        ver = ver.strip().splitlines()[-1] if ver.strip() else "?"
        info[path] = ver
        out("    {}\n      realpath={}  изменён={}  --version={} (код {})".format(path, real, mtime, ver, code))
        pkg = find_package_dir(real)
        if pkg:
            try:
                with open(os.path.join(pkg, "package.json"), encoding="utf-8") as f:
                    pj = json.load(f)
                out("      package: {}@{}  ({})".format(pj.get("name"), pj.get("version"), pkg))
            except (OSError, ValueError):
                pass
    if len(set(info.values())) > 1:
        verdict("T1", "WARN", "в PATH несколько gigacode РАЗНЫХ версий — сервер и приложение могут запускать разные")
    elif not found and not shutil.which(base[0]):
        verdict("T1", "FAIL", "gigacode не найден в PATH")
    else:
        verdict("T1", "INFO", "версия: {}".format(", ".join(sorted(set(info.values())))))
    return resolved


def find_package_dir(path):
    """Каталог npm-пакета (с package.json) для бинаря, если он из node."""
    d = os.path.dirname(os.path.realpath(path))
    for _ in range(6):
        if os.path.isfile(os.path.join(d, "package.json")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    # Windows-шим npm: <prefix>/gigacode.cmd -> <prefix>/node_modules/<pkg>
    nm = os.path.join(os.path.dirname(path), "node_modules")
    for cand in glob.glob(os.path.join(nm, "*giga*")) + glob.glob(os.path.join(nm, "@*", "*giga*")):
        if os.path.isfile(os.path.join(cand, "package.json")):
            return cand
    return None


def t2_config(args):
    section("T2. Конфиг gigacode (~/.gigacode и соседи)")
    dirs = [os.path.join(HOME, d) for d in (".gigacode", ".qwen", ".config/gigacode")]
    if os.environ.get("APPDATA"):
        dirs.append(os.path.join(os.environ["APPDATA"], "gigacode"))
    newest = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        out("  {}".format(d))
        for root, sub, files in os.walk(d):
            depth = root[len(d):].count(os.sep)
            if depth > 1:
                sub[:] = []
                continue
            for fn in sorted(files):
                p = os.path.join(root, fn)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                newest.append((st.st_mtime, p))
                out("    {:<55} {:>8} B  {}".format(os.path.relpath(p, d), st.st_size,
                                                    time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))))
        for name in ("settings.json", "config.json"):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                try:
                    with open(p, encoding="utf-8") as f:
                        txt = f.read()
                    out("  --- {} (замаскировано) ---".format(p))
                    for l in txt.splitlines()[:120]:
                        out("    " + l)
                    auth_lines = [l.strip() for l in txt.splitlines() if re.search(r"auth|selectedType|provider|baseUrl|model", l, re.I)]
                    if auth_lines:
                        out("  строки про вход/провайдера: " + " | ".join(auth_lines[:10]))
                except OSError as e:
                    out("    не прочитать: {}".format(e))
        for p in glob.glob(os.path.join(d, "*cred*")) + glob.glob(os.path.join(d, "*oauth*")) + glob.glob(os.path.join(d, "*token*")):
            try:
                with open(p, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError):
                out("  {}: не JSON".format(p))
                continue
            keys = list(data.keys()) if isinstance(data, dict) else type(data).__name__
            out("  {}: ключи={}".format(p, keys))
            if isinstance(data, dict):
                for k in ("expiry_date", "expires_at", "expiresAt", "expiry", "exp"):
                    if k in data:
                        v = data[k]
                        ts = v / 1000 if isinstance(v, (int, float)) and v > 1e11 else v
                        if isinstance(ts, (int, float)):
                            left = ts - time.time()
                            out("    {}: {} ({})".format(k, time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)),
                                                        "ИСТЁК" if left < 0 else "осталось {:.0f} мин".format(left / 60)))
                            if left < 0:
                                verdict("T2", "FAIL", "токен в {} истёк".format(os.path.basename(p)))
    for p in (os.path.join(args.cwd, ".env"), os.path.join(args.cwd, ".gigacode", ".env"), os.path.join(HOME, ".env")):
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as f:
                    names = [l.split("=", 1)[0].strip() for l in f if "=" in l and not l.lstrip().startswith("#")]
                out("  {}: переменные {}".format(p, names))
            except OSError:
                pass
    if newest:
        newest.sort(reverse=True)
        out("  Последние изменённые файлы конфигурации:")
        for mt, p in newest[:5]:
            out("    {}  {}".format(time.strftime("%Y-%m-%d %H:%M", time.localtime(mt)), p))
        verdict("T2", "INFO", "последнее изменение конфига: {} ({}) — совпадает со временем, когда сломалось?".format(
            time.strftime("%Y-%m-%d %H:%M", time.localtime(newest[0][0])), os.path.basename(newest[0][1])))
    else:
        verdict("T2", "WARN", "конфиг-каталог gigacode не найден")


ENV_INTEREST = re.compile(r"giga|qwen|openai|anthropic|acp|token|api_?key|auth|proxy|ca_?cert|node_|ssl|tls|base_?url|electron", re.I)


def env_names(env):
    return {k: v for k, v in env.items() if ENV_INTEREST.search(k)}


def t3_env(args, desktop_envs):
    section("T3. Переменные окружения")
    mine = env_names(os.environ)
    out("  У нас (этот shell):")
    for k in sorted(mine):
        out("    {}=<{} симв.>".format(k, len(mine[k])) if SECRET_KEY_RE.search(k) else "    {}={}".format(k, mine[k]))
    if not desktop_envs:
        verdict("T3", "SKIP", "окружение процесса десктоп-приложения не прочитано (оно не запущено или нет прав)")
        return
    for pid, denv in desktop_envs.items():
        theirs = env_names(denv)
        only_theirs = sorted(set(theirs) - set(mine))
        diff_val = sorted(k for k in set(theirs) & set(mine) if theirs[k] != mine[k])
        out("  Процесс {} (десктоп): есть только у него: {}".format(pid, only_theirs or "—"))
        out("  Процесс {}: отличаются значения: {}".format(pid, diff_val or "—"))
        for k in only_theirs:
            v = theirs[k]
            out("    {}={}".format(k, "<{} симв.>".format(len(v)) if SECRET_KEY_RE.search(k) else v))
        if only_theirs or diff_val:
            verdict("T3", "WARN", "у агента десктопа есть переменные, которых нет у нас: {} — см. T6 'env десктопа'".format(
                ", ".join(only_theirs + diff_val)))
        else:
            verdict("T3", "OK", "значимых отличий окружения нет")


def list_processes():
    """[(pid, cmdline)]"""
    res = []
    if IS_WIN:
        _, o = run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"], timeout=60)
        try:
            for it in json.loads(o):
                if it.get("CommandLine"):
                    res.append((str(it["ProcessId"]), it["CommandLine"]))
        except ValueError:
            pass
    else:
        _, o = run(["ps", "axww", "-o", "pid=,command="])
        for l in o.splitlines():
            l = l.strip()
            if l:
                pid, _, c = l.partition(" ")
                res.append((pid, c.strip()))
    return res


def read_proc_env(pid):
    if IS_WIN:
        return None
    p = "/proc/{}/environ".format(pid)
    if os.path.exists(p):
        try:
            with open(p, "rb") as f:
                return dict(x.split("=", 1) for x in f.read().decode("utf-8", "replace").split("\0") if "=" in x)
        except OSError:
            return None
    code, o = run(["ps", "eww", "-o", "command=", "-p", str(pid)])
    if code != 0 or not o.strip():
        return None
    env = {}
    for m in re.finditer(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=(\S*)", o):
        env[m.group(1)] = m.group(2)
    return env or None


def t4_desktop(args):
    section("T4. Десктоп-приложение gigacode")
    me = str(os.getpid())
    procs = list_processes()
    acp = [(p, c) for p, c in procs if "--acp" in c and p != me and "acp_diag" not in c]
    giga = [(p, c) for p, c in procs if re.search(r"giga", c, re.I) and p != me and "acp_diag" not in c]
    out("  Процессы с 'giga' в командной строке:")
    for p, c in giga[:30]:
        out("    {:>7}  {}".format(p, c[:400]))
    out("  Процессы с --acp: {}".format(len(acp)))
    desktop_cmds, desktop_envs = [], {}
    for p, c in acp:
        out("    {:>7}  {}".format(p, c))
        desktop_cmds.append(c)
        env = read_proc_env(p)
        if env:
            desktop_envs[p] = env
        else:
            out("      (окружение не прочитать)")
    # где установлено приложение и его логи
    cands = []
    if sys.platform == "darwin":
        cands += glob.glob("/Applications/*[Gg]iga*") + glob.glob(os.path.join(HOME, "Applications/*[Gg]iga*"))
        logdirs = glob.glob(os.path.join(HOME, "Library/Application Support/*[Gg]iga*")) + \
            glob.glob(os.path.join(HOME, "Library/Logs/*[Gg]iga*"))
    elif IS_WIN:
        for base in (os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", ""), os.environ.get("ProgramFiles", "")):
            if base:
                cands += glob.glob(os.path.join(base, "*[Gg]iga*")) + glob.glob(os.path.join(base, "Programs", "*[Gg]iga*"))
        logdirs = list(cands)
    else:
        cands += glob.glob("/opt/*giga*") + glob.glob("/usr/share/*giga*")
        logdirs = glob.glob(os.path.join(HOME, ".config/*[Gg]iga*"))
    out("  Установки приложения: {}".format(cands or "не найдены"))
    for app in cands:
        bins = [b for b in glob.glob(os.path.join(app, "**", "*gigacode*"), recursive=True)
                if os.path.isfile(b) and os.access(b, os.X_OK)][:10]
        if bins:
            out("    встроенные бинари gigacode: {}".format(bins))
            for b in bins[:3]:
                _, v = run([b, "--version"], timeout=20)
                out("      {} --version: {}".format(b, v.strip()[:200]))
    out("  Каталоги данных/логов приложения: {}".format(logdirs or "не найдены"))
    hits = []
    for d in logdirs:
        for f in glob.glob(os.path.join(d, "**", "*.log"), recursive=True)[:50] + \
                glob.glob(os.path.join(d, "**", "*.json"), recursive=True)[:50]:
            try:
                if os.path.getsize(f) > 30 * 1024 * 1024:
                    continue
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for l in fh:
                        if re.search(r"acp|authenticate|authMethod|methodId|unauthor|401|403|token", l, re.I):
                            hits.append("{}: {}".format(os.path.relpath(f, d), l.strip()[:300]))
            except OSError:
                pass
    if hits:
        out("  Строки из логов приложения про acp/auth (последние 40):")
        for h in hits[-40:]:
            out("    " + h)
    if acp:
        verdict("T4", "INFO", "десктоп держит {} процесс(а) --acp; их командные строки используются в T6".format(len(acp)))
    else:
        verdict("T4", "INFO", "живых процессов --acp нет. Запустите десктоп-приложение и откройте чат, "
                              "затем перезапустите диагностику — так прочитаем его аргументы и env")
    return desktop_cmds, desktop_envs


def t5_cli(args, base):
    section("T5. Обычный режим без ACP: gigacode -p")
    if args.quick:
        verdict("T5", "SKIP", "--quick")
        return None
    code, o = run(base + ["-p", "Ответь одним словом: ok"], timeout=180, cwd=args.cwd,
                  env=dict(os.environ, NO_COLOR="1"))
    out("  код: {}".format(code))
    out(tail(o, 20))
    ok = code == 0 and o.strip() != ""
    if ok:
        verdict("T5", "OK", "-p работает → учётка/сеть в порядке, проблема в протоколе ACP")
    else:
        verdict("T5", "FAIL", "-p тоже не работает → проблема во входе/сети/конфиге, а не в ACP")
    return ok


def acp_session(base, extra, args, env=None, label="", caps=None, auth=None, prompt=False, keep=False):
    """Одна попытка: initialize → [authenticate] → session/new → [prompt]. Возвращает dict с итогом."""
    cmd = base + ["--acp"] + extra
    res = {"label": label, "cmd": cmd}
    try:
        c = Acp(cmd, args.cwd, env=env, label=label)
    except OSError as e:
        res["fail"] = "spawn: {}".format(e)
        return res
    res["conn"] = c
    caps = caps if caps is not None else {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}
    init, e = c.call("initialize", {"protocolVersion": 1, "clientCapabilities": caps,
                                    "clientInfo": {"name": "acp-diag", "version": "1"}}, timeout=args.timeout)
    res["init"], res["init_err"] = init, e
    if e:
        res["fail"] = "initialize: " + err_str(e)
    else:
        if auth:
            r, e = c.call("authenticate", auth, timeout=args.auth_timeout)
            res["auth_res"], res["auth_err"] = r, e
            if e:
                res["fail"] = "authenticate: " + err_str(e)
        if "fail" not in res:
            s, e = c.call("session/new", {"cwd": args.cwd, "mcpServers": []}, timeout=args.timeout)
            res["new"], res["new_err"] = s, e
            if e:
                res["fail"] = "session/new: " + err_str(e)
            elif prompt:
                sid = s.get("sessionId")
                p, e = c.call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text",
                                                 "text": "Ответь одним словом: ok"}]}, timeout=args.prompt_timeout)
                res["prompt"], res["prompt_err"] = p, e
                text = "".join(((u.get("params") or {}).get("update") or {}).get("content", {}).get("text", "")
                               for u in c.updates
                               if ((u.get("params") or {}).get("update") or {}).get("sessionUpdate") == "agent_message_chunk"
                               and isinstance(((u.get("params") or {}).get("update") or {}).get("content"), dict))
                res["answer"] = text
                if e:
                    res["fail"] = "session/prompt: " + err_str(e)
    res["garbage"] = list(c.garbage)
    if not keep:
        c.close()
    res["exit"] = c.proc.poll()
    res["stderr"] = c.stderr_tail()
    return res


def report_attempt(r):
    out("  [{}] {}".format(r["label"], " ".join(r["cmd"])))
    if r.get("fail"):
        out("    ОТКАЗ на " + r["fail"])
    else:
        out("    OK: sessionId={}".format((r.get("new") or {}).get("sessionId")))
    if r.get("prompt") is not None or r.get("prompt_err"):
        out("    prompt: stopReason={} ответ={!r}".format((r.get("prompt") or {}).get("stopReason"),
                                                         (r.get("answer") or "")[:200]))
    if r.get("garbage"):
        out("    !!! агент пишет НЕ-JSON в stdout ({} строк), первая: {}".format(len(r["garbage"]), r["garbage"][0][:200]))
    if r.get("fail") and r.get("stderr", "").strip():
        out("    stderr агента:\n" + r["stderr"])


def t6_handshake(args, base, desktop_cmds, desktop_envs):
    section("T6. Рукопожатие ACP при разных аргументах / capabilities / окружении")
    results = []
    variants = [
        ("голый --acp", []),
        ("как gigacode-serve", ["--approval-mode", "auto-edit"]),
        ("approval default", ["--approval-mode", "default"]),
    ]
    for dc in desktop_cmds[:2]:
        parts = shlex.split(dc, posix=not IS_WIN)
        if "--acp" in parts:
            extra = parts[parts.index("--acp") + 1:]
            variants.append(("аргументы десктопа", extra))
    for label, extra in variants:
        r = acp_session(base, extra, args, label=label)
        report_attempt(r)
        results.append(r)
    # capabilities: вдруг агенту теперь нужен fs/terminal от клиента
    r = acp_session(base, [], args, label="caps fs+terminal=true",
                    caps={"fs": {"readTextFile": True, "writeTextFile": True}, "terminal": True})
    report_attempt(r)
    results.append(r)
    # окружение десктопа
    for pid, denv in list(desktop_envs.items())[:1]:
        env = dict(os.environ)
        env.update(denv)
        r = acp_session(base, [], args, env=env, label="env десктопа (pid {})".format(pid))
        report_attempt(r)
        results.append(r)

    first = results[0]
    init = first.get("init") or {}
    out("")
    out("  initialize от агента (голый --acp):")
    out("    protocolVersion : {}".format(init.get("protocolVersion")))
    out("    agentInfo       : {}".format(json.dumps(init.get("agentInfo"), ensure_ascii=False)))
    out("    agentCapabilities: {}".format(json.dumps(init.get("agentCapabilities"), ensure_ascii=False)))
    out("    authMethods     : {}".format(json.dumps(init.get("authMethods"), ensure_ascii=False, indent=2)))
    rest = {k: v for k, v in init.items() if k not in ("protocolVersion", "agentInfo", "agentCapabilities", "authMethods")}
    if rest:
        out("    прочие поля     : {}".format(json.dumps(rest, ensure_ascii=False)))
    if init.get("protocolVersion") not in (None, 1):
        verdict("T6", "WARN", "агент отвечает protocolVersion={} (мы шлём 1)".format(init.get("protocolVersion")))
    ok = [r["label"] for r in results if not r.get("fail")]
    bad = [r["label"] for r in results if r.get("fail")]
    if first.get("init_err"):
        verdict("T6", "FAIL", "initialize не проходит: " + err_str(first["init_err"]))
    elif ok and bad:
        verdict("T6", "WARN", "session/new проходит только в вариантах: {}; отказ в: {}".format(ok, bad))
    elif ok:
        verdict("T6", "OK", "session/new проходит без authenticate во всех вариантах")
    else:
        verdict("T6", "FAIL", "session/new отклоняется во всех вариантах: {}".format(first.get("fail")))
    if any(r.get("garbage") for r in results):
        verdict("T6", "WARN", "агент печатает не-JSON в stdout — ломает протокол")
    return results


def t7_auth(args, base, handshake):
    section("T7. Авторизация через authenticate")
    init = (handshake[0].get("init") or {}) if handshake else {}
    methods = init.get("authMethods") or []
    if not methods:
        verdict("T7", "INFO", "агент не предлагает authMethods")
        return []
    results = []
    for m in methods:
        mid = m.get("id")
        desc = json.dumps(m, ensure_ascii=False)
        if args.skip_oauth and re.search(r"oauth|browser|login|sso", desc, re.I):
            out("  пропускаю {} (--skip-oauth): {}".format(mid, desc))
            continue
        out("  метод {}: {}".format(mid, desc))
        r = acp_session(base, [], args, label="auth " + str(mid), auth={"methodId": mid}, prompt=not args.quick)
        report_attempt(r)
        if r.get("auth_err"):
            out("    ошибка authenticate целиком: {}".format(json.dumps(r["auth_err"], ensure_ascii=False, indent=2)))
        if r.get("auth_res") is not None:
            out("    ответ authenticate: {}".format(json.dumps(r["auth_res"], ensure_ascii=False)))
        results.append(r)
        if TOKEN:
            shapes = [
                ("_meta.token", {"methodId": mid, "_meta": {"token": TOKEN}}),
                ("_meta.apiKey", {"methodId": mid, "_meta": {"apiKey": TOKEN}}),
                ("_meta.accessToken", {"methodId": mid, "_meta": {"accessToken": TOKEN}}),
                ("token", {"methodId": mid, "token": TOKEN}),
                ("apiKey", {"methodId": mid, "apiKey": TOKEN}),
                ("credentials", {"methodId": mid, "credentials": {"token": TOKEN}}),
            ]
            for name, params in shapes:
                r = acp_session(base, [], args, label="auth {} +{}".format(mid, name), auth=params,
                                prompt=not args.quick)
                report_attempt(r)
                results.append(r)
            for var in args.token_env:
                env = dict(os.environ, **{var: TOKEN})
                r = acp_session(base, [], args, env=env, label="env {}=<token>".format(var),
                                auth={"methodId": mid}, prompt=not args.quick)
                report_attempt(r)
                results.append(r)
    good = [r["label"] for r in results if not r.get("fail")]
    if good:
        verdict("T7", "OK", "РАБОТАЕТ: {} — так и надо делать в gigacode-serve".format(good))
    else:
        verdict("T7", "FAIL", "ни один способ authenticate не дал сессию. Смотрите тексты ошибок выше и T9"
                + ("" if TOKEN else "; повторите с GIGACODE_DIAG_TOKEN=<токен>"))
    return results


def t8_prompt(args, base, handshake):
    section("T8. Ход session/prompt (отказ может прийти только при обращении к модели)")
    if args.quick:
        verdict("T8", "SKIP", "--quick")
        return
    ok = next((r for r in handshake if not r.get("fail")), None)
    if not ok:
        verdict("T8", "SKIP", "ни одна сессия без authenticate не создалась — см. T7, там prompt тоже проверяется")
        return
    r = acp_session(base, list(ok["cmd"][ok["cmd"].index("--acp") + 1:]), args, label="prompt", prompt=True)
    report_attempt(r)
    if r.get("fail"):
        verdict("T8", "FAIL", "сессия создаётся, но ход отклонён: " + r["fail"]
                + (" — похоже на авторизацию" if is_auth_error(r.get("prompt_err")) else ""))
    else:
        verdict("T8", "OK", "агент ответил: {!r}".format((r.get("answer") or "")[:100]))


def t9_source(args, binpath):
    section("T9. Что ждёт агент — поиск по исходникам gigacode")
    pkg = find_package_dir(binpath)
    if not pkg:
        verdict("T9", "SKIP", "не нашёл каталог пакета для {}".format(binpath))
        return
    out("  пакет: {}".format(pkg))
    files = []
    for root, sub, fs in os.walk(pkg):
        sub[:] = [s for s in sub if s not in (".git", "test", "tests", "__tests__")]
        # node_modules самого пакета смотрим только для @*giga*/acp-подобных
        if os.path.basename(root) == "node_modules":
            sub[:] = [s for s in sub if re.search(r"giga|qwen|acp|agent-client", s, re.I) or s.startswith("@")]
        for f in fs:
            if f.endswith((".js", ".mjs", ".cjs")) and not f.endswith(".map"):
                p = os.path.join(root, f)
                try:
                    if os.path.getsize(p) < 40 * 1024 * 1024:
                        files.append(p)
                except OSError:
                    pass
    out("  JS-файлов: {}".format(len(files)))
    pats = [
        ("authMethods", r"authMethods"),
        ("authenticate", r"[\"']authenticate[\"']|async authenticate\s*\("),
        ("methodId", r"methodId"),
        ("auth required", r"[Aa]uthentication required|authRequired|AUTH_REQUIRED|-32000"),
        ("_meta", r"_meta\b"),
        ("acp флаги", r"[\"']--?acp[\"']|experimental-acp|ACP_"),
    ]
    env_vars = set()
    shown = 0
    for p in files:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                src = f.read()
        except OSError:
            continue
        for m in re.finditer(r"process\.env\.([A-Z][A-Z0-9_]{2,})|process\.env\[[\"']([A-Z][A-Z0-9_]{2,})[\"']\]", src):
            v = m.group(1) or m.group(2)
            if re.search(r"GIGA|QWEN|ACP|TOKEN|AUTH|KEY|OPENAI|BASE_URL|MODEL", v):
                env_vars.add(v)
        for name, pat in pats:
            for m in list(re.finditer(pat, src))[:4]:
                if shown >= args.source_snippets:
                    break
                a, b = max(0, m.start() - 250), min(len(src), m.end() + 350)
                snippet = re.sub(r"\s+", " ", src[a:b])
                out("  [{}] {}:{}".format(name, os.path.relpath(p, pkg), src.count("\n", 0, m.start()) + 1))
                out("      …" + snippet + "…")
                shown += 1
    out("")
    out("  Переменные окружения, которые читает gigacode (giga/qwen/acp/token/auth/key/model):")
    for v in sorted(env_vars):
        out("    {}{}".format(v, "  (задана у нас)" if v in os.environ else ""))
    verdict("T9", "INFO", "найдено {} фрагментов и {} переменных env — по ним видно, что надо передать".format(
        shown, len(env_vars)))


def t10_concurrency(args, base):
    section("T10. Два процесса --acp одновременно (блокировка/единственный экземпляр)")
    a = acp_session(base, [], args, label="параллельно A", keep=True)
    b = acp_session(base, [], args, label="параллельно B", keep=True)
    report_attempt(a)
    report_attempt(b)
    for r in (a, b):
        if r.get("conn"):
            r["conn"].close()
    locks = []
    for d in (os.path.join(HOME, ".gigacode"), os.path.join(HOME, ".qwen")):
        locks += [p for p in glob.glob(os.path.join(d, "**", "*"), recursive=True)
                  if re.search(r"lock|\.pid$|\.sock$", p, re.I)]
    if locks:
        out("  lock/pid/sock файлы: {}".format(locks[:20]))
    if a.get("fail") is None and b.get("fail"):
        verdict("T10", "FAIL", "второй процесс получает отказ, пока жив первый: " + b["fail"])
    elif a.get("fail") == b.get("fail"):
        verdict("T10", "OK" if not a.get("fail") else "INFO", "одновременный запуск ведёт себя так же, как одиночный")
    else:
        verdict("T10", "WARN", "A: {} / B: {}".format(a.get("fail") or "ok", b.get("fail") or "ok"))


def t11_server(args):
    section("T11. gigacode-serve: POST /session")
    if not args.server_dir:
        verdict("T11", "SKIP", "не задан --server-dir")
        return
    srv = os.path.join(os.path.expanduser(args.server_dir), "server.py")
    if not os.path.isfile(srv):
        verdict("T11", "SKIP", "нет {}".format(srv))
        return
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    cmd = [sys.executable, srv, "--port", str(port), "--workdir", args.cwd, "--cmd", args.cmd]
    out("  запуск: {}".format(" ".join(cmd)))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=os.path.dirname(srv))
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen("http://127.0.0.1:{}/".format(port), timeout=1)
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        req = urllib.request.Request("http://127.0.0.1:{}/session".format(port), method="POST",
                                     data=json.dumps({"sessionScope": "thread"}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=args.timeout + 30) as r:
                body = r.read().decode()
                out("  {} {}".format(r.status, body[:2000]))
                verdict("T11", "OK", "сервер создал сессию")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            out("  HTTP {}: {}".format(e.code, body[:3000]))
            verdict("T11", "FAIL", "сервер вернул {}".format(e.code))
        except Exception as e:  # noqa: BLE001
            verdict("T11", "FAIL", repr(e))
    finally:
        p.terminate()
        try:
            o = p.communicate(timeout=5)[0].decode("utf-8", "replace")
            out("  лог сервера:\n" + tail(o, 30))
        except Exception:  # noqa: BLE001
            p.kill()


# ---------------------------------------------------------------- main
def main():
    global TRAFFIC
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmd", default=os.environ.get("GIGACODE_CMD", "gigacode"), help="как запускать gigacode")
    ap.add_argument("--cwd", default=os.getcwd(), help="рабочий каталог сессии")
    ap.add_argument("--timeout", type=float, default=60, help="таймаут initialize/session/new, с")
    ap.add_argument("--auth-timeout", type=float, default=90, help="таймаут authenticate, с (OAuth может открыть браузер)")
    ap.add_argument("--prompt-timeout", type=float, default=240)
    ap.add_argument("--quick", action="store_true", help="без -p и без запросов к модели")
    ap.add_argument("--skip-oauth", action="store_true", help="не вызывать authenticate для oauth/browser-методов")
    ap.add_argument("--token-env", action="append", default=[],
                    help="имя env, куда подставить GIGACODE_DIAG_TOKEN (можно несколько раз)")
    ap.add_argument("--server-dir", help="каталог gigacode-serve (server.py) для T11")
    ap.add_argument("--source-snippets", type=int, default=40, help="сколько фрагментов исходников показать в T9")
    ap.add_argument("--only", help="только эти теории, напр. T6,T7,T9")
    args = ap.parse_args()
    args.cwd = os.path.abspath(args.cwd)
    if TOKEN and not args.token_env:
        args.token_env = ["GIGACODE_API_KEY", "GIGACODE_TOKEN", "GIGACHAT_CREDENTIALS", "OPENAI_API_KEY"]

    os.makedirs(OUT_DIR, exist_ok=True)
    TRAFFIC = open(os.path.join(OUT_DIR, "traffic.log"), "w", encoding="utf-8")
    only = set((args.only or "").upper().replace(" ", "").split(",")) - {""}

    def want(t):
        return not only or t in only

    section("acp_diag: {}  |  {} {}  |  Python {}".format(time.strftime("%Y-%m-%d %H:%M:%S"), platform.system(),
                                                        platform.release(), platform.python_version()))
    out("  cmd={}  cwd={}  токен для проверок: {}".format(args.cmd, args.cwd, "есть" if TOKEN else "нет"))
    base = shlex.split(args.cmd, posix=not IS_WIN)

    binpath = t1_binary(args) if want("T1") else (shutil.which(base[0]) or base[0])
    if want("T2"):
        t2_config(args)
    desktop_cmds, desktop_envs = t4_desktop(args) if (want("T4") or want("T3") or want("T6")) else ([], {})
    if want("T3"):
        t3_env(args, desktop_envs)
    if want("T5"):
        t5_cli(args, base)
    handshake = t6_handshake(args, base, desktop_cmds, desktop_envs) if (want("T6") or want("T7") or want("T8")) else []
    if want("T7"):
        t7_auth(args, base, handshake)
    if want("T8"):
        t8_prompt(args, base, handshake)
    if want("T9"):
        t9_source(args, binpath)
    if want("T10"):
        t10_concurrency(args, base)
    if want("T11"):
        t11_server(args)

    section("ИТОГ")
    for t, st, txt in SUMMARY:
        out("  [{:<4}] {:<4} {}".format(st, t, txt))
    out("")
    out("  Отчёт:  {}".format(os.path.join(OUT_DIR, "report.txt")))
    out("  Трафик: {}".format(os.path.join(OUT_DIR, "traffic.log")))
    out("  Секреты замаскированы автоматически, но просмотрите файлы перед отправкой.")
    TRAFFIC.close()
    with open(os.path.join(OUT_DIR, "report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(REPORT) + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nпрервано")
        if REPORT:
            os.makedirs(OUT_DIR, exist_ok=True)
            with open(os.path.join(OUT_DIR, "report.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(REPORT) + "\n")
