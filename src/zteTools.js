// ZTE T3000 tools for the VivoPC MCP server, added 2026-12-24.
//
// These tools wrap the locally installed /usr/local/bin/zte-t3000 CLI
// (source versioned in tools/zte-t3000.py) through execFile with an
// argument array: no shell, no password argument, ever. Authentication
// reuses the session cookie created interactively on VivoPC with
// `zte-t3000 login-test`; when that session is missing or expired the
// authenticated tools return login_required instead of prompting.
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import * as z from 'zod/v4';

const execFileAsync = promisify(execFile);
const CLI = process.env.ZTE_T3000_CLI || '/usr/local/bin/zte-t3000';
const SESSION_CANDIDATES = [
  process.env.ZTE_T3000_SESSION_FILE,
  '/root/.cache/zte-t3000/cookies.txt',
  '/home/stefan1578/.cache/zte-t3000/cookies.txt'
].filter(Boolean);
const BLOCKED_GOFORM_IDS = new Set([
  'LOGIN',
  'LOGOUT',
  'DEVELOPER_OPTION_LOGIN',
  'RESTORE_FACTORY_SETTINGS',
  'SHUTDOWN_DEVICE'
]);

function text(value) {
  return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] };
}

function sessionFile() {
  return SESSION_CANDIDATES.find(file => {
    try { return fs.statSync(file).isFile(); } catch { return false; }
  }) ?? null;
}

async function runCli(args, timeout = 20000) {
  const session = sessionFile();
  const fullArgs = session ? ['--session-file', session, ...args] : ['--no-session', ...args];
  try {
    const { stdout, stderr } = await execFileAsync(CLI, fullArgs, {
      timeout,
      maxBuffer: 1048576,
      env: { ...process.env, ZTE_T3000_PASSWORD: '' }
    });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim(), sessionFile: session };
  } catch (error) {
    return {
      ok: false,
      stdout: (error?.stdout ?? '').toString().trim(),
      stderr: (error?.stderr ?? '').toString().trim(),
      error: error?.message ?? 'zte-t3000 failed',
      sessionFile: session
    };
  }
}

function parseJson(result) {
  if (!result.ok) {
    return {
      ok: false,
      error: result.stderr.replace(/^Errore:\s*/, '') || result.error,
      sessionFile: result.sessionFile
    };
  }
  try {
    return { ok: true, data: JSON.parse(result.stdout), sessionFile: result.sessionFile };
  } catch {
    return { ok: true, data: result.stdout, sessionFile: result.sessionFile };
  }
}

async function requireSession() {
  const result = parseJson(await runCli(['get', 'loginfo']));
  if (result.ok && result.data?.loginfo === 'ok') return null;
  return text({
    ok: false,
    error: 'login_required',
    message: 'Sessione amministrativa ZTE assente o scaduta. Esegui `zte-t3000 login-test` in un terminale sul VivoPC e inserisci la password amministrativa al prompt nascosto; non inviarla in chat o come argomento MCP.',
    sessionFile: result.sessionFile
  });
}

export function addZteTools(server, audit = async () => {}) {
  const tool = (name, title, description, inputSchema, handler) => {
    server.registerTool(name, { title, description, inputSchema }, async args => {
      const started = Date.now();
      try {
        const result = await handler(args ?? {});
        await audit(name, 'completed', Date.now() - started);
        return result;
      } catch (error) {
        await audit(name, 'failed', Date.now() - started);
        return text({ ok: false, error: error?.message ?? 'unknown error' });
      }
    });
  };

  tool('zte_t3000_status', 'ZTE T3000 status',
    'Model, firmware, mode, admin session state, LAN/WAN addresses, port state and Wi-Fi client counts of the ZTE T3000 at 192.168.0.150. Read-only; works without an admin session, richer with one.',
    {},
    async () => text(parseJson(await runCli(['status', '--json']))));

  tool('zte_t3000_clients', 'ZTE T3000 LAN/Wi-Fi stations',
    'Station table learned by the ZTE T3000 (hostname, IP, MAC, SSID index, type). In BRIDGE mode this includes wired LAN devices, not only Wi-Fi clients. Requires the cached admin session. Read-only.',
    {},
    async () => {
      const login = await requireSession();
      if (login) return login;
      return text(parseJson(await runCli(['clients', '--json'])));
    });

  tool('zte_t3000_wifi', 'ZTE T3000 Wi-Fi state',
    'Wi-Fi state of the ZTE T3000: SSIDs, authentication type, band steering, mesh role, guest state and client counts. Passwords are never returned. Requires the cached admin session. Read-only.',
    {},
    async () => {
      const login = await requireSession();
      if (login) return login;
      return text(parseJson(await runCli(['wifi', '--json'])));
    });

  tool('zte_t3000_log', 'ZTE T3000 log',
    'Last lines of the ZTE T3000 device log (/messages) when the firmware exposes it; on LIVET3000GV1.0.0B01 in BRIDGE mode /messages returns 404 and this returns a clear unavailable error with syslog_mode/debug_level. Requires the cached admin session. Read-only.',
    { lines: z.number().int().min(1).max(1000).default(100) },
    async ({ lines = 100 }) => {
      const login = await requireSession();
      if (login) return login;
      const result = await runCli(['log', '--lines', String(lines)]);
      return text(result.ok
        ? { ok: true, lines, log: result.stdout, sessionFile: result.sessionFile }
        : parseJson(result));
    });

  tool('zte_t3000_get', 'ZTE T3000 goform fields',
    'Read named goform fields from the ZTE T3000. Sensitive fields (password, PSK, secret, token, IMEI/IMSI, PIN/PUK, GPS) are blocked or redacted by the CLI and cannot be revealed through MCP. Set authenticated=false only for fields the device exposes without login.',
    {
      fields: z.array(z.string().regex(/^[A-Za-z0-9_]{1,80}$/)).min(1).max(50),
      authenticated: z.boolean().default(true)
    },
    async ({ fields, authenticated = true }) => {
      if (authenticated) {
        const login = await requireSession();
        if (login) return login;
      }
      const args = ['get', ...fields];
      if (authenticated) args.push('--auth');
      return text(parseJson(await runCli(args)));
    });

  tool('zte_t3000_set', 'ZTE T3000 goform set',
    'Send one authenticated goform SET command to the ZTE T3000 with string parameters. Requires confirm=true. LOGIN, LOGOUT, developer login, factory reset and shutdown are blocked. This changes device configuration: use only for a change the user explicitly requested, after reading the current value.',
    {
      goformId: z.string().regex(/^[A-Z0-9_]{2,80}$/),
      params: z.record(
        z.string().regex(/^[A-Za-z0-9_]{1,80}$/),
        z.string().max(500)
      ).default({}),
      confirm: z.literal(true)
    },
    async ({ goformId, params = {} }) => {
      if (BLOCKED_GOFORM_IDS.has(goformId)) {
        return text({ ok: false, error: `goformId bloccato: ${goformId}` });
      }
      const entries = Object.entries(params);
      if (entries.length > 50) return text({ ok: false, error: 'troppi parametri (max 50)' });
      const login = await requireSession();
      if (login) return login;
      const args = ['set', goformId, ...entries.map(([key, value]) => `${key}=${value}`), '--yes'];
      return text(parseJson(await runCli(args)));
    });

  tool('zte_t3000_reboot', 'ZTE T3000 reboot',
    'Reboot the ZTE T3000. Requires confirm=true and the cached admin session. Wi-Fi and bridged traffic through the device drop until it comes back.',
    { confirm: z.literal(true) },
    async () => {
      const login = await requireSession();
      if (login) return login;
      const result = await runCli(['reboot', '--yes']);
      return text(result.ok
        ? { ok: true, message: result.stdout, sessionFile: result.sessionFile }
        : parseJson(result));
    });
}
