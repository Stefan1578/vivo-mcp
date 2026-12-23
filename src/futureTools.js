import fs from 'node:fs';
import os from 'node:os';
import { execSync } from 'node:child_process';
import Database from 'better-sqlite3';
import * as z from 'zod/v4';

function addFutureTools(server) {
  // 1. Home Assistant Integration
  server.tool('home_assistant_call', 'Chiama un servizio su Home Assistant (es. luci, switch, scene)', {
    domain: z.string(),
    service: z.string(),
    entity_id: z.string().optional(),
    data: z.record(z.any()).optional()
  }, async ({ domain, service, entity_id, data = {} }) => {
    const haUrl = process.env.HA_URL || 'http://homeassistant.local:8123';
    const haToken = process.env.HA_TOKEN || '';
    if (!haToken) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'HA_TOKEN non configurato nelle variabili di ambiente' }, null, 2) }] };
    }
    const payload = { ...data };
    if (entity_id) payload.entity_id = entity_id;
    try {
      const response = await fetch(`${haUrl}/api/services/${domain}/${service}`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${haToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      return { content: [{ type: 'text', text: JSON.stringify({ success: response.ok, status: response.status, result }, null, 2) }] };
    } catch (err) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: err.message }, null, 2) }] };
    }
  });

  // 2. Docker Container Management
  server.tool('docker_manage', 'Gestisce container Docker locali (ps, start, stop, restart, logs)', {
    action: z.enum(['ps', 'start', 'stop', 'restart', 'logs']),
    container: z.string().optional()
  }, async ({ action, container }) => {
    try {
      let cmd = 'docker ps -a --format "{{json .}}"';
      if (action === 'start') cmd = `docker start ${container}`;
      if (action === 'stop') cmd = `docker stop ${container}`;
      if (action === 'restart') cmd = `docker restart ${container}`;
      if (action === 'logs') cmd = `docker logs --tail 100 ${container}`;
      const out = execSync(cmd, { encoding: 'utf8', timeout: 10000 });
      return { content: [{ type: 'text', text: out }] };
    } catch (err) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: err.message, stderr: err.stderr?.toString() }, null, 2) }] };
    }
  });

  // 3. Telegram Bot Notifications
  server.tool('send_telegram_notification', 'Invia un messaggio Telegram tramite Bot', {
    message: z.string(),
    chat_id: z.string().optional()
  }, async ({ message, chat_id }) => {
    const token = process.env.TELEGRAM_BOT_TOKEN || '';
    const defChat = process.env.TELEGRAM_CHAT_ID || '';
    const targetChat = chat_id || defChat;
    if (!token || !targetChat) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID non configurati' }, null, 2) }] };
    }
    try {
      const resp = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: targetChat, text: message, parse_mode: 'Markdown' })
      });
      const resJson = await resp.json();
      return { content: [{ type: 'text', text: JSON.stringify(resJson, null, 2) }] };
    } catch (err) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: err.message }, null, 2) }] };
    }
  });

  // 4. System Metrics History (SQLite)
  server.tool('system_metrics_history', 'Registra e restituisce metriche di sistema storiche su SQLite locale', {
    action: z.enum(['record', 'query']),
    limit: z.number().default(20)
  }, async ({ action, limit }) => {
    const dbPath = '/opt/vivo-mcp/metrics.db';
    const db = new Database(dbPath);
    db.exec('CREATE TABLE IF NOT EXISTS metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, load TEXT, memory TEXT, disk TEXT)');
    
    if (action === 'record') {
      const load = os.loadavg().join(',');
      const totalMem = os.totalmem();
      const freeMem = os.freemem();
      const memStr = `${Math.round((totalMem - freeMem) / 1024 / 1024)}MB / ${Math.round(totalMem / 1024 / 1024)}MB`;
      const disk = execSync('df -h / --output=pcent | tail -n 1', { encoding: 'utf8' }).trim();
      
      db.prepare('INSERT INTO metrics (timestamp, load, memory, disk) VALUES (?, ?, ?, ?)').run(new Date().toISOString(), load, memStr, disk);
      return { content: [{ type: 'text', text: JSON.stringify({ success: true, recorded: { load, memory: memStr, disk } }, null, 2) }] };
    } else {
      const rows = db.prepare('SELECT * FROM metrics ORDER BY id DESC LIMIT ?').all(limit);
      return { content: [{ type: 'text', text: JSON.stringify(rows, null, 2) }] };
    }
  });
}
export { addFutureTools };
