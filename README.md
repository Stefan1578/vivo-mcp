# Vivo MCP - Smart Home & LAN Automation Control Server

**Vivo MCP** (`vivo-lan-control`) è un server Model Context Protocol (MCP) avanzato e sicuro, eseguito su un nodo VivoPC (`192.168.0.40`) all'interno della rete domestica. Combina la potenza di **Desktop Commander** con una suite completa di strumenti per la gestione, la diagnostica e l'automazione della LAN e dei dispositivi connessi.

---

## 🏗️ Architettura e Componenti Chiave

1. **Core & Trasporto**:
   - Framework Express con SDK ufficiale MCP (`@modelcontextprotocol/sdk`).
   - Autenticazione sicura basata su token Bearer.
   - Integrazione nativa con **Desktop Commander** (gestione file, terminale, processi).

2. **Memoria Persistente (SQLite)**:
   - Database locale integrato (`/var/lib/vivo-mcp/db/memory.db`) gestito tramite `better-sqlite3`.
   - Tabelle dedicate per:
     - **`kv_store`**: Key-value store persistente per preferenze, configurazioni e stato.
     - **`notes`**: Knowledge base strutturata per guide, note tecniche e osservazioni.
     - **`device_history`**: Storico dello stato di salute dei dispositivi di rete.

3. **Strumenti di Rete e LAN (`INVENTORY`)**:
   - Monitoraggio in tempo reale di oltre 20 dispositivi sulla rete domestica (`192.168.0.0/24`) tra cui OPNsense, router Xiaomi BE3600, Access Point, switch, QNAP NAS, TV, ricevitore Denon, telecamere Reolink e dispositivi Android.
   - Sondaggio TCP (`net_check`), ping ICMP (`ping_host`), lookup DNS (`dns_lookup`), e ispezione tabella ARP tramite OPNsense (`network_inventory`).

4. **Diagnostica e Controllo Remoto**:
   - **SSH sicuro (`ssh_run` / `ssh_exec`)**: Esecuzione di comandi diagnostici o amministrativi su dispositivi gestiti (OpenWrt, OPNsense, Android TV, ecc.).
   - **ADB nativo (`adb_devices`, `adb_connect`, `adb_read`)**: Controllo e diagnostica non intrusiva su dispositivi Android connessi sulla LAN.
   - **Controllo Servizi (`service_control`)**: Monitoraggio, controllo sintassi, backup automatici e riavvio sicuro del servizio systemd `vivo-mcp.service` con rollback automatico in caso di errore.

5. **Ricerca Web e GitHub**:
   - Strumenti di ricerca sicuri sul web (DuckDuckGo HTML) e scraping pagine (`web_search`, `web_open`, `news_search`).
   - Integrazione con le API REST di GitHub (`github_search`).

---

## 🛠️ Elenco Completo dei Tool MCP Disponibili

### Desktop Commander Tools
- `get_config`, `set_config_value`, `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `read_file`, `read_multiple_files`, `write_file`, `write_pdf`, `create_directory`, `list_directory`, `move_file`, `start_search`, `get_more_search_results`, `stop_search`, `list_searches`, `get_file_info`, `edit_block`, `get_usage_stats`, `get_recent_tool_calls`, `give_feedback_to_desktop_commander`.

### LAN & Rete
- `net_check`, `ping_host`, `dns_lookup`, `network_inventory`.

### Diagnostica Avanzata (SSH & ADB)
- `ssh_run`, `ssh_exec`, `diagnose_device`, `http_check`, `adb_devices`, `adb_connect`, `adb_read`.

### Memoria Persistente (SQLite)
- `memory_set`, `memory_get`, `memory_list_keys`, `memory_add_note`, `memory_search_notes`.

### Utility & Web
- `ping`, `audit_read`, `service_control`, `web_search`, `web_open`, `news_search`, `github_search`.
