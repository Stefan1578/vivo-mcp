#!/usr/bin/env python3
"""CLI per switch managed Realtek RTL8373 (Ampcom WAMJHJ-8125MNG,
keepLiNK KP-9000-9XHML-X) tramite interfaccia web CGI.

Autenticazione dell'interfaccia: POST /login.cgi con
Response = MD5(username + password) e cookie admin=<Response>.
La password viene chiesta con prompt nascosto e non viene salvata;
viene salvato solo il cookie di sessione (0600), che su questi
firmware e' deterministico e quindi equivalente a un hash della
password: trattare il file di sessione come una credenziale.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

PROFILES = {
    "ampcom": {"host": "192.168.0.250", "label": "Ampcom WAMJHJ-8125MNG"},
    "keeplink": {"host": "192.168.0.254", "label": "keepLiNK KP-9000-9XHML-X"},
}
PAGE_RE = re.compile(r"^[a-z0-9_]+(?:\?page=[a-z0-9_]+)?$")


class SwitchError(RuntimeError):
    pass


class TableParser(HTMLParser):
    """Estrae tabelle HTML come liste di righe di celle testuali."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self.title = ""
        self.links: list[str] = []
        self._table: list[list[str]] | None = None
        self._row: list[str] | None = None
        self._cell: list[str] | None = None
        self._in_title = False
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "table":
            self._table = []
        elif tag == "tr" and self._table is not None:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append(" ")
        elif tag == "input" and self._cell is not None:
            value = attr.get("value", "")
            if value:
                self._cell.append(value)
        elif tag == "option" and self._cell is not None and "selected" in attr:
            self._cell.append("")  # il testo dell'option arriva come data

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False
        elif tag in ("td", "th") and self._cell is not None and self._row is not None:
            text = re.sub(r"\s+", " ", "".join(self._cell)).strip()
            self._row.append(text)
            self._cell = None
        elif tag == "tr" and self._row is not None and self._table is not None:
            if any(cell for cell in self._row):
                self._table.append(self._row)
            self._row = None
        elif tag == "table" and self._table is not None:
            if self._table:
                self.tables.append(self._table)
            self._table = None

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title += data
        if self._cell is not None:
            self._cell.append(data)


def parse_page(body: str) -> dict:
    parser = TableParser()
    parser.feed(body)
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", body, flags=re.I | re.S)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    text = re.sub(r"\s+", " ", text).strip()
    script_links = re.findall(r"""["'](/?[A-Za-z0-9_./-]+\.cgi(?:\?[A-Za-z0-9_=&-]+)?)["']""", body)
    return {
        "title": parser.title.strip(),
        "tables": parser.tables,
        "links": sorted(set(parser.links) | set(script_links)),
        "text": text,
    }


def is_login_page(body: str) -> bool:
    if "login.cgi" in body and ("inpwd" in body or "Password" in body and "Response" in body):
        return True
    # Pagina di rinvio JS alla login quando la sessione non e' valida.
    return bool(re.search(r"location[^;<]{0,40}login\.cgi", body)) and len(body) < 2000


# Pagine mai scrivibili dal set generico: credenziali, firmware, reset,
# restore, logout e le azioni con comando dedicato (reboot/save).
BLOCKED_SET_PAGES = {"login", "logout", "user", "fwug", "reset", "config_back", "reboot", "save"}


def normalize_page(page: str) -> str:
    if not PAGE_RE.match(page):
        raise SwitchError("nome pagina non valido: usa es. info, port, vlan, port?page=stats")
    if ".cgi" in page:
        return page
    if "?" in page:
        return page.replace("?", ".cgi?", 1)
    return page + ".cgi"


class FormParser(HTMLParser):
    """Form di una pagina: action/method/campi, valori password mai esposti."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None
        self._sel: dict | None = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "form":
            self._cur = {"action": attr.get("action"), "method": (attr.get("method") or "get").lower(), "fields": []}
            self.forms.append(self._cur)
        elif self._cur is not None and tag == "input":
            name, typ = attr.get("name"), (attr.get("type") or "text").lower()
            if name and typ not in ("submit", "button", "reset", "image"):
                self._cur["fields"].append({
                    "name": name,
                    "type": typ,
                    "value": "" if typ == "password" else attr.get("value", ""),
                    "checked": "checked" in attr,
                })
        elif self._cur is not None and tag == "select":
            self._sel = {"name": attr.get("name"), "type": "select", "options": [], "selected": []}
            self._cur["fields"].append(self._sel)
        elif self._sel is not None and tag == "option":
            value = attr.get("value", "")
            self._sel["options"].append(value)
            if "selected" in attr:
                self._sel["selected"].append(value)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None
            self._sel = None
        elif tag == "select":
            self._sel = None


def parse_forms(body: str) -> list[dict]:
    parser = FormParser()
    parser.feed(body)
    return [form for form in parser.forms if form["fields"]]


class SwitchClient:
    def __init__(self, profile: str, host: str, session_file: Path | None):
        self.profile = profile
        self.host = host
        self.base = f"http://{host}"
        self.session_file = session_file
        self.username: str | None = None
        self.cookie_hash: str | None = None
        self.pages: dict[str, str] = {}
        self.probe: list[dict] = []
        self._load_session()

    def _load_session(self) -> None:
        if not self.session_file or not self.session_file.is_file():
            return
        try:
            data = json.loads(self.session_file.read_text())
        except (OSError, json.JSONDecodeError):
            return
        if data.get("host") == self.host:
            self.username = data.get("username")
            self.cookie_hash = data.get("cookie_admin")
            if isinstance(data.get("pages"), dict):
                self.pages = {str(k): str(v) for k, v in data["pages"].items()}

    def _save_session(self) -> None:
        if not self.session_file:
            return
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.session_file.parent, 0o700)
        payload = {
            "profile": self.profile,
            "host": self.host,
            "username": self.username,
            "cookie_admin": self.cookie_hash,
            "pages": self.pages,
        }
        fd = os.open(self.session_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(payload, handle)
        os.chmod(self.session_file, 0o600)

    def request_raw(self, path: str, data=None, cookie: bool = True) -> tuple[int, str]:
        # Ampcom firmware richiede Referer same-host, altrimenti 404 sulle .cgi.
        headers = {"User-Agent": "Mozilla/5.0 rtl-switch/1.0", "Referer": self.base + "/"}
        if cookie and self.cookie_hash:
            headers["Cookie"] = f"admin={self.cookie_hash}"
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(self.base + path, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=8) as response:
                return response.status, response.read(2_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(200_000).decode("utf-8", "replace")
        except OSError as exc:
            raise SwitchError(f"{self.host} non raggiungibile: {exc}") from exc

    def request(self, path: str, data=None, cookie: bool = True) -> str:
        status, body = self.request_raw(path, data=data, cookie=cookie)
        if status >= 400:
            raise SwitchError(f"HTTP {status} da {path}")
        return body

    def login(self, username: str, password: str) -> dict:
        digest = hashlib.md5((username + password).encode()).hexdigest()
        self.username = username
        self.cookie_hash = digest
        body = self.request(
            "/login.cgi",
            data={
                "username": username,
                "password": password,
                "Response": digest,
                "language": "EN",
            },
        )
        if "Password error" in body or "密码错误" in body or is_login_page(body):
            self.cookie_hash = None
            raise SwitchError("username o password errati")
        # Firmware diversi espongono pagine diverse (KeepLink: /info.cgi;
        # Ampcom piu' recente: /info.cgi 404). Segui i link della risposta
        # di login e prova le candidate note, salvando la mappa trovata.
        landing = parse_page(body)
        landing["raw"] = body
        candidates: list[str] = []
        for link in landing["links"]:
            path = link if link.startswith("/") else "/" + link
            if path not in candidates and "login.cgi" not in path:
                candidates.append(path)
        for path in ["/info.cgi", "/index.cgi", "/main.cgi", "/home.cgi", "/system.cgi",
                     "/menu.cgi", "/top.cgi", "/left.cgi", "/status.cgi", "/port.cgi"]:
            if path not in candidates:
                candidates.append(path)
        self.probe = []
        found: dict[str, dict] = {}
        for path in candidates[:24]:
            status, page_body = self.request_raw(path)
            page = parse_page(page_body)
            page["raw"] = page_body
            usable = status == 200 and not is_login_page(page_body) and len(page_body) > 200
            self.probe.append({
                "path": path,
                "status": status,
                "bytes": len(page_body),
                "title": page["title"],
                "tables": len(page["tables"]),
                "links": page["links"][:20],
                "usable": usable,
            })
            if usable:
                found[path] = page
        # Mappa pagine: info = prima con tabella etichetta/valore o titolo info/system;
        # ports/stats dai nomi noti se utilizzabili.
        for path, page in found.items():
            info = info_dict(page)
            if "info" not in self.pages and (info.get("device_model") or info.get("model")
                                             or "information" in page["title"].lower()):
                self.pages["info"] = path
        if "/port.cgi" in found:
            self.pages.setdefault("ports", "/port.cgi")
            status, stats_body = self.request_raw("/port.cgi?page=stats")
            if status == 200 and not is_login_page(stats_body):
                self.pages.setdefault("stats", "/port.cgi?page=stats")
        self._save_session()
        info_path = self.pages.get("info")
        if info_path and info_path in found:
            result = found[info_path]
        elif found:
            result = next(iter(found.values()))
        else:
            result = landing
        result["probe"] = self.probe
        result["pages"] = dict(self.pages)
        return result

    def get_page(self, path: str) -> dict:
        body = self.request(path)
        parsed = parse_page(body)
        parsed["raw"] = body
        return parsed

    def authenticated_page(self, path: str) -> dict:
        if not self.cookie_hash:
            raise SwitchError(
                f"nessuna sessione per {self.profile}: esegui `rtl-switch {self.profile} login-test` "
                "su VivoPC e inserisci le credenziali al prompt"
            )
        page = self.get_page(path)
        if is_login_page(page["raw"]):
            raise SwitchError(
                f"sessione {self.profile} scaduta o non valida: riesegui "
                f"`rtl-switch {self.profile} login-test` su VivoPC"
            )
        return page

    def post_page(self, path: str, fields: list[tuple[str, str]]) -> dict:
        if not self.cookie_hash:
            raise SwitchError(f"nessuna sessione per {self.profile}: esegui prima il login")
        body = self.request(path, data=fields)
        if is_login_page(body):
            raise SwitchError(f"sessione {self.profile} scaduta o non valida: riesegui il login")
        page = parse_page(body)
        page["raw"] = body
        return page


def info_dict(page: dict) -> dict:
    """info.cgi: tabella etichetta/valore -> dict; fallback tabelle grezze."""
    result: dict[str, str] = {}
    for table in page["tables"]:
        for row in table:
            if len(row) >= 2 and row[0] and row[1]:
                key = re.sub(r"[^a-z0-9]+", "_", row[0].lower()).strip("_")
                if key and key not in result:
                    result[key] = row[1]
    return result


def print_tables(page: dict) -> None:
    for index, table in enumerate(page["tables"]):
        if index:
            print()
        widths = [max(len(row[i]) if i < len(row) else 0 for row in table) for i in range(max(len(r) for r in table))]
        for row in table:
            print("  ".join((row[i] if i < len(row) else "").ljust(widths[i]) for i in range(len(widths))).rstrip())
    if not page["tables"]:
        print(page["text"][:2000])


def emit(data, as_json: bool, page: dict | None = None) -> int:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    elif page is not None:
        print_tables(page)
    elif isinstance(data, dict):
        width = max((len(k) for k in data), default=0)
        for key, value in data.items():
            print(f"{key.ljust(width)}  {value}")
    else:
        print(data)
    return 0


def cmd_login_test(client: SwitchClient, args) -> int:
    username = args.username or input("Username [admin]: ").strip() or "admin"
    password = getpass.getpass(f"Password {client.profile} ({client.host}): ")
    if not password:
        raise SwitchError("password vuota")
    info = client.login(username, password)
    data = {"profile": client.profile, "host": client.host, "login": "ok", **info_dict(info)}
    if args.json:
        return emit(data, True)
    print(f"Login {client.profile} OK ({client.host}). Sessione salvata in {client.session_file}.")
    return emit(info_dict(info), False)


def cmd_status(client: SwitchClient, args) -> int:
    try:
        page = client.authenticated_page(client.pages.get("info", "/info.cgi"))
        data = {"profile": client.profile, "host": client.host, "session": "ok", **info_dict(page)}
        return emit(data, args.json, page if not info_dict(page) else None)
    except SwitchError as exc:
        root = parse_page(client.request("/", cookie=False))
        data = {
            "profile": client.profile,
            "host": client.host,
            "reachable": True,
            "model_title": root["title"],
            "session": str(exc),
        }
        return emit(data, args.json)


def cmd_ports(client: SwitchClient, args) -> int:
    page = client.authenticated_page(client.pages.get("ports", "/port.cgi"))
    return emit({"profile": client.profile, "host": client.host, "tables": page["tables"]}, args.json, page)


def cmd_stats(client: SwitchClient, args) -> int:
    page = client.authenticated_page(client.pages.get("stats", "/port.cgi?page=stats"))
    return emit({"profile": client.profile, "host": client.host, "tables": page["tables"]}, args.json, page)


def cmd_page(client: SwitchClient, args) -> int:
    name = normalize_page(args.page)
    page = client.authenticated_page("/" + name)
    data = {
        "profile": client.profile,
        "host": client.host,
        "page": name,
        "title": page["title"],
        "links": page["links"],
        "tables": page["tables"],
        "text": page["text"][:4000],
    }
    return emit(data, args.json, page)


def cmd_forms(client: SwitchClient, args) -> int:
    name = normalize_page(args.page)
    page = client.authenticated_page("/" + name)
    data = {
        "profile": client.profile,
        "host": client.host,
        "page": name,
        "title": page["title"],
        "forms": parse_forms(page["raw"]),
    }
    return emit(data, True)


def cmd_set(client: SwitchClient, args) -> int:
    name = normalize_page(args.page)
    base = name.split(".cgi")[0].split("/")[-1]
    if base in BLOCKED_SET_PAGES:
        raise SwitchError(f"pagina bloccata per set generico: {base} (credenziali/firmware/reset/restore/logout o comando dedicato)")
    if not args.yes:
        raise SwitchError("set richiede --yes: modifica la configurazione dello switch")
    fields: list[tuple[str, str]] = []
    for item in args.fields:
        if "=" not in item:
            raise SwitchError(f"campo non valido (serve chiave=valore): {item}")
        key, value = item.split("=", 1)
        if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", key):
            raise SwitchError(f"nome campo non valido: {key}")
        fields.append((key, value))
    page = client.post_page("/" + name, fields)
    data = {
        "profile": client.profile,
        "host": client.host,
        "page": name,
        "sent_fields": [key for key, _ in fields],
        "title": page["title"],
        "tables": page["tables"],
        "text": page["text"][:2000],
        "note": "POST accettato dallo switch; verifica con page/status. La configurazione potrebbe richiedere save per persistere al reboot.",
    }
    return emit(data, args.json, page)


def cmd_reboot(client: SwitchClient, args) -> int:
    if not args.yes:
        raise SwitchError("reboot richiede --yes")
    client.post_page("/reboot.cgi", [("cmd", "reboot")])
    return emit({"profile": client.profile, "host": client.host, "reboot": "inviato"}, args.json)


def cmd_save(client: SwitchClient, args) -> int:
    if not args.yes:
        raise SwitchError("save richiede --yes")
    client.post_page("/save.cgi", [("cmd", "save")])
    return emit({"profile": client.profile, "host": client.host, "save": "inviato"}, args.json)


def cmd_logout(client: SwitchClient, args) -> int:
    if client.session_file and client.session_file.exists():
        client.session_file.unlink()
        print(f"Sessione locale {client.profile} rimossa ({client.session_file}).")
    else:
        print(f"Nessuna sessione locale per {client.profile}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rtl-switch", description="Gestione switch Realtek RTL8373 via CGI web")
    parser.add_argument("profile", choices=sorted(PROFILES), help="ampcom (.250) o keeplink (.254)")
    parser.add_argument("--host", help="sovrascrive l'IP del profilo")
    parser.add_argument("--session-file", help="file sessione alternativo")
    parser.add_argument("--no-session", action="store_true", help="non leggere/salvare la sessione")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func in [
        ("login-test", cmd_login_test),
        ("status", cmd_status),
        ("ports", cmd_ports),
        ("stats", cmd_stats),
        ("logout", cmd_logout),
    ]:
        p = sub.add_parser(name)
        p.add_argument("--json", action="store_true")
        if name == "login-test":
            p.add_argument("--username", help="username amministrativo (default: prompt, admin)")
        p.set_defaults(func=func)
    p = sub.add_parser("page", help="legge una pagina CGI autenticata, es. vlan o port?page=stats")
    p.add_argument("page")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_page)
    p = sub.add_parser("forms", help="elenca form e campi di una pagina CGI (valori password mai esposti)")
    p.add_argument("page")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_forms)
    p = sub.add_parser("set", help="POST di configurazione a una pagina CGI: set PAGINA chiave=valore... --yes")
    p.add_argument("page")
    p.add_argument("fields", nargs="+")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_set)
    for name, func in [("reboot", cmd_reboot), ("save", cmd_save)]:
        p = sub.add_parser(name)
        p.add_argument("--yes", action="store_true")
        p.add_argument("--json", action="store_true")
        p.set_defaults(func=func)

    args = parser.parse_args(argv)
    host = args.host or PROFILES[args.profile]["host"]
    if args.no_session:
        session_file = None
    elif args.session_file:
        session_file = Path(args.session_file).expanduser()
    else:
        session_file = Path.home() / ".cache" / "rtl-switch" / f"{args.profile}.json"
    client = SwitchClient(args.profile, host, session_file)
    try:
        return args.func(client, args)
    except SwitchError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
