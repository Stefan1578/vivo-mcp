#!/usr/bin/env python3
"""CLI di gestione per ZTE T3000 e MC889 tramite API goform autenticata.

La password amministrativa viene chiesta con getpass e non viene salvata.
La sessione HTTP puo' essere conservata in un cookie jar con permessi 0600.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PROFILES = {
    "t3000": {
        "label": "ZTE T3000",
        "host": os.environ.get("ZTE_T3000_HOST", "192.168.0.150"),
        "session": Path.home() / ".cache" / "zte-t3000" / "cookies.txt",
        "password_env": "ZTE_T3000_PASSWORD",
    },
    "mc889": {
        "label": "ZTE MC889",
        "host": os.environ.get("ZTE_MC889_HOST", "192.168.254.1"),
        "session": Path.home() / ".cache" / "zte-mc889" / "cookies.txt",
        "password_env": "ZTE_MC889_PASSWORD",
    },
}


def default_device() -> str:
    env = os.environ.get("ZTE_DEVICE", "").lower()
    if env in PROFILES:
        return env
    return "mc889" if "mc889" in Path(sys.argv[0]).name.lower() else "t3000"
SENSITIVE_RE = re.compile(
    r"(password|passwd|psk|secret|token|imei|imsi|msisdn|gps|pin|puk)", re.I
)
BLOCKED_GOFORM = {
    "LOGIN",
    "LOGOUT",
    "DEVELOPER_OPTION_LOGIN",
    "RESTORE_FACTORY_SETTINGS",
    "SHUTDOWN_DEVICE",
}


def sha256_hex(value: str) -> str:
    # L'implementazione SHA256 dell'interfaccia ZTE restituisce hex maiuscolo;
    # il firmware confronta la stringa in modo case-sensitive.
    return hashlib.sha256(value.encode("utf-8")).hexdigest().upper()


def redact(value: Any, show_sensitive: bool = False) -> Any:
    if show_sensitive:
        return value
    if isinstance(value, dict):
        return {
            key: ("<redacted>" if SENSITIVE_RE.search(str(key)) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class ZteError(RuntimeError):
    pass


class ZteClient:
    def __init__(self, host: str, session_file: Path | None, timeout: float = 8.0, device: str = "t3000"):
        self.device = device if device in PROFILES else "t3000"
        self.label = PROFILES[self.device]["label"]
        self.base = f"http://{host}"
        self.timeout = timeout
        self.session_file = session_file
        self.cookies = http.cookiejar.MozillaCookieJar(
            str(session_file) if session_file else None
        )
        if session_file and session_file.exists():
            try:
                self.cookies.load(ignore_discard=True, ignore_expires=True)
            except (OSError, http.cookiejar.LoadError):
                pass
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self._rd_params: tuple[str, str] | None = None

    def save_session(self) -> None:
        if not self.session_file:
            return
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.session_file.parent, 0o700)
        except OSError:
            pass
        self.cookies.save(ignore_discard=True, ignore_expires=True)
        try:
            os.chmod(self.session_file, 0o600)
        except OSError:
            pass

    def clear_session(self) -> None:
        self.cookies.clear()
        if self.session_file:
            try:
                self.session_file.unlink()
            except FileNotFoundError:
                pass

    def request(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        method: str = "GET",
    ) -> bytes:
        params = params or {}
        url = self.base + path
        data = None
        if method == "GET" and params:
            url += "?" + urllib.parse.urlencode(params)
        elif method == "POST":
            data = urllib.parse.urlencode(params).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Referer": self.base + "/index.html",
                "X-Requested-With": "XMLHttpRequest",
                "User-Agent": f"zte-{self.device}-cli/1.0",
                "Accept": "application/json, text/javascript, */*; q=0.01",
            },
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace").strip()
            raise ZteError(f"HTTP {exc.code} da {path}: {body[:200]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ZteError(f"{self.label} non raggiungibile a {self.base}: {exc}") from exc

    @staticmethod
    def parse_json(raw: bytes) -> dict[str, Any]:
        text = raw.decode("utf-8", "replace").strip()
        if text.startswith("(") and text.endswith(")"):
            text = text[1:-1].strip()
        if not text:
            return {}
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ZteError(f"Risposta non JSON dal {self.label}: {text[:200]!r}") from exc
        if not isinstance(value, dict):
            raise ZteError(f"Risposta JSON inattesa dal {self.label}: {value!r}")
        return value

    def get_fields(self, fields: list[str]) -> dict[str, Any]:
        params: dict[str, Any] = {
            "isTest": "false",
            "cmd": ",".join(fields),
            "_": int(time.time() * 1000),
        }
        if len(fields) > 1:
            params["multi_data"] = "1"
        return self.parse_json(
            self.request("/goform/goform_get_cmd_process", params, "GET")
        )

    def is_logged_in(self) -> bool:
        try:
            return self.get_fields(["loginfo"]).get("loginfo") == "ok"
        except ZteError:
            return False

    def login(self, password: str | None = None, force: bool = False) -> None:
        # force: loginfo puo' dire ok per una sessione altrui/scaduta mentre
        # i campi autenticati restano vuoti (visto su MC889 2026-12-24).
        if not force and self.is_logged_in():
            return
        if password is None:
            password = os.environ.get(PROFILES[self.device]["password_env"])
        if not password:
            if not sys.stdin.isatty():
                raise ZteError(
                    "Serve la password amministrativa: esegui il comando da terminale "
                    f"interattivo oppure imposta {PROFILES[self.device]['password_env']} solo per la sessione shell."
                )
            password = getpass.getpass(f"Password amministrativa {self.label}: ")
        ld = str(self.get_fields(["LD"]).get("LD", ""))
        if not ld:
            raise ZteError(f"Il {self.label} non ha fornito il token LD per il login.")
        encoded = sha256_hex(sha256_hex(password) + ld)
        result = self.parse_json(
            self.request(
                "/goform/goform_set_cmd_process",
                {"isTest": "false", "goformId": "LOGIN", "password": encoded},
                "POST",
            )
        )
        code = str(result.get("result", ""))
        if code not in {"0", "4"}:
            messages = {
                "1": "login rifiutato",
                "2": "un altro utente risulta gia' collegato",
                "3": "password amministrativa errata",
                "5": "login bloccato o riservato all'interfaccia locale/LCD",
            }
            raise ZteError(messages.get(code, f"login fallito, result={code!r}"))
        self.save_session()
        if not self.is_logged_in():
            raise ZteError("Login accettato ma sessione non verificata (loginfo != ok).")

    def ensure_auth(self) -> None:
        if not self.is_logged_in():
            self.login()

    def ad_token(self) -> str:
        if self._rd_params is None:
            versions = self.get_fields(["wa_inner_version", "cr_version"])
            self._rd_params = (
                str(versions.get("wa_inner_version", "")),
                str(versions.get("cr_version", "")),
            )
        rd = str(self.get_fields(["RD"]).get("RD", ""))
        if not rd:
            raise ZteError(f"Il {self.label} non ha fornito il token RD per la scrittura.")
        return sha256_hex(sha256_hex(self._rd_params[0] + self._rd_params[1]) + rd)

    def post_goform(
        self, goform_id: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "isTest": "false",
            "goformId": goform_id,
        }
        payload.update(params or {})
        if goform_id not in {"LOGIN", "SET_WEB_LANGUAGE"}:
            payload["AD"] = self.ad_token()
        return self.parse_json(
            self.request("/goform/goform_set_cmd_process", payload, "POST")
        )

    def logout(self) -> dict[str, Any]:
        result = self.post_goform("LOGOUT")
        self.clear_session()
        return result


def print_json(value: Any, show_sensitive: bool = False) -> None:
    print(json.dumps(redact(value, show_sensitive), indent=2, ensure_ascii=False))


def print_kv(data: dict[str, Any], labels: list[tuple[str, str]]) -> None:
    width = max(len(label) for label, _ in labels)
    for label, key in labels:
        value = data.get(key, "")
        if value == "":
            value = "-"
        print(f"{label:<{width}}  {value}")


MC889_STATUS_FIELDS = [
    "model_name", "wa_inner_version", "cr_version", "opms_wan_mode",
    "opms_wan_auto_mode", "loginfo", "network_type", "network_provider",
    "signalbar", "ppp_status", "modem_main_state", "simcard_roam",
    "lan_ipaddr", "wan_ipaddr", "ipv6_wan_ipaddr", "realtime_tx_bytes",
    "realtime_rx_bytes", "realtime_time", "monthly_tx_bytes",
    "monthly_rx_bytes", "syslog_mode", "debug_level", "sntp_syn_done",
]

SIGNAL_FIELDS = [
    "network_type", "network_provider", "signalbar", "rssi", "rscp",
    "ecno", "sinr", "lte_rsrp", "lte_rsrq", "lte_snr", "lte_rssi",
    "Z5g_rsrp", "Z5g_rsrq", "Z5g_sinr", "nr5g_rsrp", "nr5g_rsrq",
    "nr5g_snr", "cell_id", "phy_cell_id", "lte_pci", "nr5g_pci",
    "Z5g_CELL_ID", "Z5g_SA_band", "enodeb_id", "lte_band", "nr_band",
    "ca_status", "lte_ca_pcell_band", "lte_ca_scell_band",
    "nr_ca_pcell_band", "nr_ca_scell_band", "wan_lte_ca",
    "ppp_status", "modem_main_state", "wan_ipaddr", "ipv6_wan_ipaddr",
]


def cmd_signal(client: ZteClient, args: argparse.Namespace) -> int:
    client.ensure_auth()
    data = client.get_fields(SIGNAL_FIELDS)
    if args.json:
        print_json(data)
        return 0
    print_kv(data, [(key, key) for key in SIGNAL_FIELDS])
    return 0


def cmd_status(client: ZteClient, args: argparse.Namespace) -> int:
    if client.device == "mc889":
        data = client.get_fields(MC889_STATUS_FIELDS)
        if args.json:
            print_json(data)
            return 0
        print_kv(data, [(key, key) for key in MC889_STATUS_FIELDS])
        return 0
    fields = [
        "model_name",
        "cr_version",
        "wa_version",
        "web_version",
        "opms_wan_mode",
        "opms_wan_auto_mode",
        "loginfo",
        "lan_ipaddr",
        "wan_ipaddr",
        "port_status",
        "mwan_wanlan1_link_state",
        "mwan_wanlan1_link_mode",
        "mwan_wanlan2_link_state",
        "mwan_wanlan2_link_mode",
        "wifi_onoff_state",
        "wifi_chip1_ssid1_access_sta_num",
        "wifi_chip2_ssid1_access_sta_num",
        "wifi_chip1_ssid2_access_sta_num",
        "wifi_chip2_ssid2_access_sta_num",
        "app_debug_mode",
        "developer_option_loginfo",
        "syslog_mode",
        "debug_level",
        "sntp_syn_done",
    ]
    data = client.get_fields(fields)
    if args.json:
        print_json(data)
        return 0
    print_kv(
        data,
        [
            ("Modello", "model_name"),
            ("Firmware", "cr_version"),
            ("Versione web", "web_version"),
            ("Modalita'", "opms_wan_mode"),
            ("Modalita' auto", "opms_wan_auto_mode"),
            ("Sessione admin", "loginfo"),
            ("IP LAN", "lan_ipaddr"),
            ("IP WAN", "wan_ipaddr"),
            ("Porte", "port_status"),
            ("WAN/LAN1 link", "mwan_wanlan1_link_state"),
            ("WAN/LAN1 modo", "mwan_wanlan1_link_mode"),
            ("WAN/LAN2 link", "mwan_wanlan2_link_state"),
            ("WAN/LAN2 modo", "mwan_wanlan2_link_mode"),
            ("Wi-Fi attivo", "wifi_onoff_state"),
            ("Client 2,4 GHz", "wifi_chip1_ssid1_access_sta_num"),
            ("Client 5 GHz", "wifi_chip2_ssid1_access_sta_num"),
            ("Client guest 2,4", "wifi_chip1_ssid2_access_sta_num"),
            ("Client guest 5", "wifi_chip2_ssid2_access_sta_num"),
            ("Debug app", "app_debug_mode"),
            ("Developer login", "developer_option_loginfo"),
            ("Syslog mode", "syslog_mode"),
            ("Debug level", "debug_level"),
            ("SNTP sincronizzato", "sntp_syn_done"),
        ],
    )
    return 0


def parse_station_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return []
        return parse_station_list(parsed)
    return []


BAND_FIELDS = [
    "net_select", "net_select_mode", "network_type", "network_provider",
    "wan_active_band", "wan_active_channel", "lte_band", "bandwidth",
    "nr5g_action_band", "nr5g_action_channel", "nr5g_action_nsa_band",
    "nr5g_action_sa_band", "lte_band_lock", "nr5g_band_lock",
    "nr5g_sa_band_lock", "nr5g_nsa_band_lock", "lte_pci_lock",
    "lte_earfcn_lock", "wan_lte_ca", "lte_ca_pcell_band",
    "lte_ca_pcell_freq", "lte_ca_pcell_bandwidth", "lte_ca_scell_band",
    "lte_ca_scell_bandwidth", "lte_multi_ca_scell_info",
    "lte_multi_ca_scell_sig_info", "rmcc", "rmnc",
]


def decode_lte_band_mask(value: str) -> list[int]:
    try:
        mask = int(str(value), 0)
    except (TypeError, ValueError):
        return []
    return [band + 1 for band in range(64) if mask >> band & 1]


def cmd_bands(client: ZteClient, args: argparse.Namespace) -> int:
    """Pagina selezione bande: l'UI operatore la nasconde, i campi goform ci sono."""
    client.ensure_auth()
    data = client.get_fields(BAND_FIELDS)
    data["lte_bands_enabled"] = decode_lte_band_mask(data.get("lte_band_lock", ""))
    for key in ("nr5g_band_lock", "nr5g_sa_band_lock", "nr5g_nsa_band_lock"):
        raw = str(data.get(key) or "")
        data[key + "_list"] = [int(x) for x in raw.split(",") if x.strip().isdigit()]
    if args.json:
        print_json(data)
        return 0
    print_kv(data, [(key, key) for key in BAND_FIELDS])
    print(f"{'lte_bands_enabled':<28}  {data['lte_bands_enabled']}")
    print(f"{'nr5g_bands_enabled':<28}  {data['nr5g_band_lock_list']}")
    return 0


NR_BANDS_KNOWN = {1, 2, 3, 5, 7, 8, 20, 28, 38, 41, 50, 51, 66, 70, 71,
                  74, 75, 76, 77, 78, 79}


def cmd_nr_lock(client: ZteClient, args: argparse.Namespace) -> int:
    """Imposta la lista bande NR abilitate (lock 5G) sul MC889.

    Comando goform WAN_PERFORM_NR5G_BAND_LOCK con nr5g_band_mask come lista
    separata da virgole (verificato live il 2026-12-24: 38,78 applicato a
    tutte e tre le liste generica/SA/NSA, ENDC n78 e PPP invariati).
    Regola utente: la n78 deve restare sempre abilitata, e' la banda 5G
    principale WindTre; le altre (es. n3 DSS di altre BTS) possono rubarla.
    """
    if not args.yes:
        raise ZteError("nr-lock modifica la selezione bande 5G: serve --yes.")
    try:
        bands = sorted({int(x) for x in args.bands.split(",") if x.strip()})
    except ValueError as exc:
        raise ZteError(f"--bands non valido: {args.bands!r} (es. 38,78)") from exc
    if not bands or not set(bands) <= NR_BANDS_KNOWN:
        raise ZteError(f"Bande NR non valide: {bands} (note: {sorted(NR_BANDS_KNOWN)})")
    if 78 not in bands:
        raise ZteError("La n78 deve restare sempre abilitata: includila in --bands.")
    client.ensure_auth()
    fields = ["network_type", "nr5g_action_band", "nr5g_band_lock",
              "nr5g_sa_band_lock", "nr5g_nsa_band_lock", "ppp_status",
              "wan_ipaddr"]
    before = client.get_fields(fields)
    if not str(before.get("nr5g_band_lock") or ""):
        raise ZteError("Sessione admin fantasma: campi bande vuoti, serve nuovo login.")
    result = client.post_goform("WAN_PERFORM_NR5G_BAND_LOCK", {
        "nr5g_band_mask": ",".join(str(b) for b in bands),
    })
    time.sleep(5)
    after = client.get_fields(fields)
    out = {
        "ok": result.get("result") == "success",
        "requested_bands": bands,
        "result": result,
        "before": before,
        "after": after,
    }
    if args.json:
        print_json(out)
    else:
        print(f"result               {result.get('result')}")
        print(f"nr5g_band_lock       {before.get('nr5g_band_lock')} -> {after.get('nr5g_band_lock')}")
        print(f"nr5g_sa_band_lock    {after.get('nr5g_sa_band_lock')}")
        print(f"nr5g_nsa_band_lock   {after.get('nr5g_nsa_band_lock')}")
        print(f"network_type         {after.get('network_type')}  nr5g_action_band={after.get('nr5g_action_band')}")
        print(f"ppp_status           {after.get('ppp_status')}  wan_ipaddr={after.get('wan_ipaddr')}")
    return 0 if out["ok"] else 1


def lte_band_mask(bands: list[int]) -> int:
    mask = 0
    for band in bands:
        if not 1 <= band <= 64:
            raise ZteError(f"Banda LTE non valida: {band}")
        mask |= 1 << (band - 1)
    return mask


def parse_scell_info(raw: str) -> list[dict[str, Any]]:
    """lte_multi_ca_scell_info: 'idx,pci,?,band,earfcn,bwMHz;' per cella secondaria."""
    cells = []
    for entry in str(raw or "").split(";"):
        parts = entry.strip().split(",")
        if len(parts) < 6 or not parts[3].isdigit():
            continue
        cells.append({
            "pci": parts[1], "band": int(parts[3]),
            "earfcn": parts[4], "bandwidth_mhz": parts[5],
        })
    return cells


def ca_snapshot(client: ZteClient) -> dict[str, Any]:
    data = client.get_fields([
        "loginfo", "ppp_status", "network_type", "lte_band_lock",
        "lte_ca_pcell_band", "lte_multi_ca_scell_info", "wan_lte_ca",
        "nr5g_action_band",
    ])
    scells = parse_scell_info(data.get("lte_multi_ca_scell_info", ""))
    pcell = str(data.get("lte_ca_pcell_band") or "")
    bands = ([int(pcell)] if pcell.isdigit() else []) + [c["band"] for c in scells]
    return {**data, "scells": scells, "aggregated_lte_bands": sorted(set(bands))}


def apply_lte_bands(client: ZteClient, mask: int) -> dict[str, Any]:
    return client.post_goform("BAND_SELECT", {
        "is_gw_band": 0, "gw_band_mask": 0,
        "is_lte_band": 1, "lte_band_mask": hex(mask),
    })


def wait_mask(client: ZteClient, mask: int, timeout: float = 40.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    snap = ca_snapshot(client)
    while time.time() < deadline:
        try:
            if int(str(snap.get("lte_band_lock") or "0"), 0) == mask:
                return snap
        except ValueError:
            pass
        time.sleep(3)
        snap = ca_snapshot(client)
    return snap


def cmd_ca_wake(client: ZteClient, args: argparse.Namespace) -> int:
    """Replica il trucco manuale: deseleziona una banda, applica, riseleziona, applica.

    Regola utente 2026-12-24: B7 e B20 sempre selezionate, sono le portanti;
    si alterna solo sulle altre bande (B1/B3).

    Forza il modem a rinegoziare l'aggregazione LTE con l'operatore.
    Ogni apply puo' interrompere la WAN per alcuni secondi.
    """
    if not args.yes:
        raise ZteError("ca-wake modifica la selezione bande e puo' interrompere la WAN: serve --yes.")
    try:
        bands = sorted({int(x) for x in args.bands.split(",") if x.strip()})
    except ValueError as exc:
        raise ZteError(f"--bands non valido: {args.bands!r} (es. 1,3,7,20)") from exc
    if len(bands) < 2 or args.toggle not in bands:
        raise ZteError("--toggle deve essere una delle bande in --bands (almeno 2 bande).")
    if args.toggle in {7, 20}:
        raise ZteError(
            f"B{args.toggle} deve restare sempre selezionata (regola utente: B7 e B20 "
            "sono le portanti, deselezionarle rischia di far cadere la connessione). "
            "Alterna sulle altre bande, es. --toggle 1 o --toggle 3."
        )
    if not {7, 20} <= set(bands):
        raise ZteError("--bands deve includere sempre B7 e B20 (portanti sempre selezionate).")
    client.ensure_auth()
    before = ca_snapshot(client)
    if not before["aggregated_lte_bands"] or not before.get("lte_band_lock"):
        # Sessione fantasma: loginfo ok ma campi vuoti. Login forzato se la
        # password e' disponibile via ambiente (guardia: credenziale cifrata).
        password = os.environ.get(PROFILES[client.device]["password_env"], "")
        if password:
            client.clear_session()
            client.login(password, force=True)
            before = ca_snapshot(client)
        if not before["aggregated_lte_bands"] or not before.get("lte_band_lock"):
            raise ZteError(
                "Sessione MC889 non valida (campi CA vuoti) e login forzato non "
                "possibile/riuscito: nessuna apply eseguita."
            )
    anchor = str(before.get("lte_band") or before.get("lte_ca_pcell_band") or "")
    if anchor.isdigit() and int(anchor) == args.toggle:
        raise ZteError(
            f"B{args.toggle} e' la banda ancora attuale: deselezionarla butterebbe giu' la cella primaria. "
            "Scegli un'altra banda da alternare con --toggle."
        )
    try:
        original_mask = int(str(before.get("lte_band_lock") or "0"), 0)
    except ValueError:
        original_mask = 0
    def relogin() -> None:
        # Ogni BAND_SELECT fa riregistrare il modem e uccide la sessione admin:
        # senza login forzato la seconda apply risponde failure (test 2026-12-24).
        password = os.environ.get(PROFILES[client.device]["password_env"], "")
        if password:
            client.clear_session()
            client.login(password, force=True)

    step1_bands = [b for b in bands if b != args.toggle]
    steps = []
    result1 = apply_lte_bands(client, lte_band_mask(step1_bands))
    snap1 = wait_mask(client, lte_band_mask(step1_bands))
    steps.append({"apply_bands": step1_bands, "mask": hex(lte_band_mask(step1_bands)),
                  "response": result1, "mask_readback": snap1.get("lte_band_lock")})
    if int(str(snap1.get("lte_band_lock") or "0"), 0) != lte_band_mask(step1_bands):
        print_json({"ok": False, "stage": "step1", "before": before, "steps": steps,
                    "error": "Maschera non applicata (AD/sessione/permessi?): nessuna seconda apply eseguita."})
        return 1
    time.sleep(args.pause)
    relogin()
    result2 = apply_lte_bands(client, lte_band_mask(bands))
    snap2 = wait_mask(client, lte_band_mask(bands))
    steps.append({"apply_bands": bands, "mask": hex(lte_band_mask(bands)),
                  "response": result2, "mask_readback": snap2.get("lte_band_lock")})
    if int(str(snap2.get("lte_band_lock") or "0"), 0) != lte_band_mask(bands):
        # Un solo retry, poi tentativo di ripristino maschera originale.
        time.sleep(args.pause)
        relogin()
        retry = apply_lte_bands(client, lte_band_mask(bands))
        snap2 = wait_mask(client, lte_band_mask(bands))
        steps.append({"retry_bands": bands, "response": retry,
                      "mask_readback": snap2.get("lte_band_lock")})
    if args.restore_original and original_mask and original_mask != lte_band_mask(bands):
        time.sleep(args.pause)
        relogin()
        result3 = apply_lte_bands(client, original_mask)
        snap3 = wait_mask(client, original_mask)
        steps.append({"restore_original_mask": hex(original_mask), "response": result3,
                      "mask_readback": snap3.get("lte_band_lock")})
    # Osserva l'aggregazione: a riposo la CA puo' disattivarsi, conta il massimo visto.
    best: list[int] = []
    deadline = time.time() + args.observe
    relogin()
    after = ca_snapshot(client)
    while True:
        if len(after["aggregated_lte_bands"]) > len(best):
            best = after["aggregated_lte_bands"]
        if set(bands) <= set(best) or time.time() >= deadline:
            break
        time.sleep(5)
        after = ca_snapshot(client)
    print_json({
        "ok": True, "before": before, "steps": steps, "after": after,
        "best_aggregated_lte_bands": best,
        "target_bands": bands,
        "all_target_aggregated": set(bands) <= set(best),
    })
    return 0


def cmd_clients(client: ZteClient, args: argparse.Namespace) -> int:
    client.ensure_auth()
    data = client.get_fields(["lan_station_list"])
    stations = parse_station_list(data.get("lan_station_list") or data.get("station_list"))
    if args.json:
        print_json(stations)
        return 0
    if not stations:
        print("Nessun client restituito da lan_station_list.")
        return 0
    print(f"{'Hostname':<28} {'IP':<16} {'MAC':<18} {'SSID idx':<8} Tipo")
    for station in stations:
        print(
            f"{str(station.get('hostname') or '-'):<28} "
            f"{str(station.get('ip_addr') or '-'):<16} "
            f"{str(station.get('mac_addr') or '-'):<18} "
            f"{str(station.get('ssid_index', '-')):<8} "
            f"{station.get('addr_type', '-')}"
        )
    return 0


def cmd_wifi(client: ZteClient, args: argparse.Namespace) -> int:
    client.ensure_auth()
    fields = [
        "wifi_onoff_state",
        "guest_switch",
        "wifi_start_mode",
        "wifi_lbd_enable",
        "mesh_switch",
        "mesh_role",
        "wifi_chip1_ssid1_ssid",
        "wifi_chip1_ssid1_auth_mode",
        "wifi_chip1_ssid1_access_sta_num",
        "wifi_chip1_ssid1_max_access_num",
        "wifi_chip1_ssid1_wifi_coverage",
        "wifi_chip2_ssid1_ssid",
        "wifi_chip2_ssid1_auth_mode",
        "wifi_chip2_ssid1_access_sta_num",
        "wifi_chip2_ssid1_max_access_num",
        "wifi_chip1_ssid2_ssid",
        "wifi_chip1_ssid2_access_sta_num",
        "wifi_chip2_ssid2_ssid",
        "wifi_chip2_ssid2_access_sta_num",
        "m_HideSSID",
    ]
    data = client.get_fields(fields)
    if args.json:
        print_json(data)
        return 0
    print_kv(
        data,
        [
            ("Wi-Fi attivo", "wifi_onoff_state"),
            ("Guest attivo", "guest_switch"),
            ("Modo Wi-Fi", "wifi_start_mode"),
            ("Band steering", "wifi_lbd_enable"),
            ("Mesh attivo", "mesh_switch"),
            ("Ruolo mesh", "mesh_role"),
            ("SSID 2,4 GHz", "wifi_chip1_ssid1_ssid"),
            ("Auth 2,4 GHz", "wifi_chip1_ssid1_auth_mode"),
            ("Client 2,4 GHz", "wifi_chip1_ssid1_access_sta_num"),
            ("Max client 2,4", "wifi_chip1_ssid1_max_access_num"),
            ("Copertura 2,4", "wifi_chip1_ssid1_wifi_coverage"),
            ("SSID 5 GHz", "wifi_chip2_ssid1_ssid"),
            ("Auth 5 GHz", "wifi_chip2_ssid1_auth_mode"),
            ("Client 5 GHz", "wifi_chip2_ssid1_access_sta_num"),
            ("Max client 5", "wifi_chip2_ssid1_max_access_num"),
            ("SSID guest 2,4", "wifi_chip1_ssid2_ssid"),
            ("Client guest 2,4", "wifi_chip1_ssid2_access_sta_num"),
            ("SSID guest 5", "wifi_chip2_ssid2_ssid"),
            ("Client guest 5", "wifi_chip2_ssid2_access_sta_num"),
            ("SSID nascosto", "m_HideSSID"),
        ],
    )
    return 0


def cmd_log(client: ZteClient, args: argparse.Namespace) -> int:
    client.ensure_auth()
    info = client.get_fields(["syslog_mode", "debug_level"])
    try:
        raw = client.request("/messages")
    except ZteError as exc:
        if "HTTP 404" in str(exc):
            raise ZteError(
                "log non disponibile su questo firmware/modalita': /messages risponde 404 "
                f"(syslog_mode={info.get('syslog_mode') or '-'}, "
                f"debug_level={info.get('debug_level') or '-'}). "
                "Gli altri comandi autenticati funzionano."
            ) from exc
        raise
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    if args.lines > 0:
        lines = lines[-args.lines :]
    if lines:
        print("\n".join(lines))
    else:
        print(
            "Log vuoto. Stato syslog: "
            f"mode={info.get('syslog_mode', '-')}, debug_level={info.get('debug_level', '-')}. "
            "Nell'interfaccia web il log viene mostrato quando debug_level=7."
        )
    return 0


def cmd_get(client: ZteClient, args: argparse.Namespace) -> int:
    sensitive = [field for field in args.fields if SENSITIVE_RE.search(field)]
    if sensitive and not args.show_sensitive:
        raise ZteError(
            "Campi sensibili bloccati: "
            + ", ".join(sensitive)
            + ". Usa --show-sensitive solo se ti servono davvero."
        )
    if args.auth:
        client.ensure_auth()
    print_json(client.get_fields(args.fields), args.show_sensitive)
    return 0


def cmd_set(client: ZteClient, args: argparse.Namespace) -> int:
    goform_id = args.goform_id.upper()
    if goform_id in BLOCKED_GOFORM:
        raise ZteError(f"goformId {goform_id} bloccato nel CLI generico.")
    if not args.yes:
        raise ZteError("Scrittura non eseguita: aggiungi --yes dopo aver verificato i parametri.")
    params: dict[str, str] = {}
    for item in args.params:
        if "=" not in item:
            raise ZteError(f"Parametro non valido {item!r}: usa chiave=valore.")
        key, value = item.split("=", 1)
        if key in {"isTest", "goformId", "AD"}:
            raise ZteError(f"Parametro riservato non modificabile: {key}")
        params[key] = value
    client.ensure_auth()
    print_json(client.post_goform(goform_id, params))
    return 0


def build_parser() -> argparse.ArgumentParser:
    device = default_device()
    parser = argparse.ArgumentParser(
        prog=f"zte-{device}",
        description="Gestione ZTE T3000/MC889 tramite API goform autenticata.",
    )
    parser.add_argument("--device", choices=sorted(PROFILES), default=device,
                        help="dispositivo: t3000 (.150) o mc889 (192.168.254.1)")
    parser.add_argument("--host", default=None, help="IP/host (default: profilo dispositivo)")
    parser.add_argument(
        "--session-file",
        default=None,
        help="Cookie jar della sessione admin (default: profilo dispositivo)",
    )
    parser.add_argument(
        "--no-session",
        action="store_true",
        help="Non leggere/salvare la sessione su disco",
    )
    parser.add_argument("--timeout", type=float, default=8.0)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("status", help="Stato generale, senza chiedere password")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("login-test", help="Verifica login amministrativo e salva sessione")
    p.set_defaults(func=lambda c, a: (c.login(), print("Login amministrativo OK."), 0)[2])

    p = sub.add_parser("logout", help="Chiude la sessione amministrativa")
    p.set_defaults(func=lambda c, a: (print_json(c.logout()), 0)[1])

    p = sub.add_parser("signal", help="Segnale cellulare dettagliato (MC889, richiede login)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_signal)

    p = sub.add_parser("bands", help="Selezione bande LTE/5G: attive, abilitate, lock (MC889)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_bands)

    p = sub.add_parser("ca-wake", help="Risveglia aggregazione LTE: deseleziona/riseleziona una banda (MC889)")
    p.add_argument("--bands", default="1,3,7,20", help="Bande LTE finali, es. 1,3,7,20")
    p.add_argument("--toggle", type=int, default=1, help="Banda da deselezionare e riselezionare (mai 7 o 20: portanti sempre selezionate)")
    p.add_argument("--pause", type=float, default=12.0, help="Secondi tra le due apply")
    p.add_argument("--observe", type=float, default=60.0, help="Secondi di osservazione CA dopo")
    p.add_argument("--restore-original", action="store_true",
                   help="Alla fine riapplica la maschera originale (tutte le bande)")
    p.add_argument("--yes", action="store_true", help="Conferma: puo' interrompere la WAN")
    p.set_defaults(func=cmd_ca_wake)

    p = sub.add_parser("nr-lock", help="Imposta le bande NR abilitate, es. 38,78 (MC889, n78 obbligatoria)")
    p.add_argument("--bands", default="38,78", help="Bande NR abilitate, es. 38,78")
    p.add_argument("--json", action="store_true")
    p.add_argument("--yes", action="store_true", help="Conferma: il 5G puo' riagganciarsi")
    p.set_defaults(func=cmd_nr_lock)

    p = sub.add_parser("clients", help="Client restituiti da lan_station_list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_clients)

    p = sub.add_parser("wifi", help="Stato Wi-Fi, SSID e client per banda")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_wifi)

    p = sub.add_parser("log", help="Ultime righe del log /messages")
    p.add_argument("--lines", type=int, default=100)
    p.set_defaults(func=cmd_log)

    p = sub.add_parser("reboot", help="Riavvia il dispositivo")
    p.add_argument("--yes", action="store_true", help="Conferma esplicita del riavvio")
    p.set_defaults(func=lambda c, a: cmd_set(c, argparse.Namespace(
        goform_id="REBOOT_DEVICE", params=[], yes=a.yes
    )))

    p = sub.add_parser("get", help="Legge campi goform grezzi")
    p.add_argument("fields", nargs="+")
    p.add_argument("--auth", action="store_true", help="Autenticati prima della lettura")
    p.add_argument("--show-sensitive", action="store_true")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("set", help="Invia un goformId di scrittura generico")
    p.add_argument("goform_id")
    p.add_argument("params", nargs="*", help="Parametri chiave=valore")
    p.add_argument("--yes", action="store_true", help="Conferma esplicita della scrittura")
    p.set_defaults(func=cmd_set)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    profile = PROFILES[args.device]
    host = args.host or profile["host"]
    if args.no_session:
        session_file = None
    elif args.session_file:
        session_file = Path(args.session_file).expanduser()
    else:
        session_file = profile["session"]
    client = ZteClient(host, session_file, args.timeout, device=args.device)
    try:
        return int(args.func(client, args))
    except ZteError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrotto.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
