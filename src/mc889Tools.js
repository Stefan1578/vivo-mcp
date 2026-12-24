// ZTE MC889 tools for the VivoPC MCP server, added 2026-12-24.
//
// Wrap /usr/local/bin/zte-mc889 (same CLI source as zte-t3000, versioned
// in tools/zte-t3000.py, device profile mc889 -> 192.168.254.1) through
// execFile with an argument array: no shell, no password argument, ever.
// Authenticated tools reuse the session cookie created interactively on
// VivoPC (one-time LAN login page or `zte-mc889 login-test`); a missing
// or expired session returns login_required instead of prompting.
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import * as z from 'zod/v4';

const execFileAsync = promisify(execFile);
const CLI = process.env.ZTE_MC889_CLI || '/usr/local/bin/zte-mc889';
const SESSION_CANDIDATES = [
  process.env.ZTE_MC889_SESSION_FILE,
  // Guard session first: mc889-ca-guard refreshes it every 15 min in daytime
  // with its encrypted credential, so it is the most reliable one. The user
  // session expires after ~10 min or when another login displaces it.
  '/var/lib/mc889-ca-guard/cookies.txt',
  '/home/stefan1578/.cache/zte-mc889/cookies.txt',
  '/root/.cache/zte-mc889/cookies.txt'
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

async function runCli(args, timeout = 30000) {
  const session = sessionFile();
  const fullArgs = session ? ['--session-file', session, ...args] : ['--no-session', ...args];
  try {
    const { stdout, stderr } = await execFileAsync(CLI, fullArgs, {
      timeout,
      maxBuffer: 2097152,
      env: { ...process.env, ZTE_MC889_PASSWORD: '', ZTE_T3000_PASSWORD: '' }
    });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim(), sessionFile: session };
  } catch (error) {
    return {
      ok: false,
      stdout: (error?.stdout ?? '').toString().trim(),
      stderr: (error?.stderr ?? '').toString().trim(),
      error: error?.message ?? 'zte-mc889 failed',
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
    message: 'Sessione amministrativa MC889 assente o scaduta. Serve un nuovo login interattivo sul VivoPC (pagina di login monouso sulla LAN o `zte-mc889 login-test` in terminale); non inviare la password in chat o come argomento MCP.',
    sessionFile: result.sessionFile
  });
}

export function addMc889Tools(server, audit = async () => {}) {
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

  tool('mc889_status', 'ZTE MC889 status',
    'Status of the ZTE MC889 5G outdoor CPE at 192.168.254.1 (WAN side of OPNsense, LTE_BRIDGE): model, firmware, mode, admin session, network type/provider, signal bars, PPP/modem state, WAN IPs and traffic counters where exposed. Read-only; works without admin session, richer with one.',
    {},
    async () => text(parseJson(await runCli(['status', '--json']))));

  tool('mc889_signal', 'ZTE MC889 cellular signal',
    'Detailed cellular signal of the ZTE MC889: LTE and 5G NR RSRP/RSRQ/SINR/RSSI, bands, PCI, cell IDs, carrier aggregation state, PPP state and WAN IPs. Requires the cached admin session. Read-only.',
    {},
    async () => {
      const login = await requireSession();
      if (login) return login;
      return text(parseJson(await runCli(['signal', '--json'])));
    });

  tool('mc889_bands', 'ZTE MC889 band selection',
    'Band-selection page data of the ZTE MC889 (hidden in the operator web UI, exposed via goform): network mode selection, currently active LTE band/channel and 5G NR band/channel, enabled LTE bands decoded from the lte_band_lock mask, enabled NR bands (all/SA/NSA lists), cell-lock fields, carrier-aggregation state and secondary-cell info. Read-only; requires the cached admin session. Changing bands is a separate explicit mc889_set request and can drop the WAN.',
    {},
    async () => {
      const login = await requireSession();
      if (login) return login;
      return text(parseJson(await runCli(['bands', '--json'])));
    });

  tool('mc889_ca_wake', 'ZTE MC889 wake LTE carrier aggregation',
    'Replicates the manual band-selection trick that wakes LTE carrier aggregation on the MC889: applies the target LTE bands minus one toggle band, waits, then re-applies the full target set (default B1+B3+B7+B20 toggling B1). Hard user rule: B7 and B20 are the carriers and must always stay selected; only toggle other bands (B1/B3), never 7 or 20, optionally restoring the original all-bands mask at the end, and observes the aggregated bands afterwards. Each apply can interrupt the WAN for some seconds. Requires confirm: true and a specific user request; never run it on a schedule without explicit user approval. Refuses to toggle B7/B20 or the current anchor band, and requires B7+B20 in the target set.',
    {
      confirm: z.literal(true),
      bands: z.array(z.number().int().min(1).max(64)).min(2).max(16).default([1, 3, 7, 20]),
      toggle_band: z.number().int().min(1).max(64).default(1),
      restore_original: z.boolean().default(false)
    },
    async (args) => {
      if (args.confirm !== true) return text({ ok: false, error: 'confirm_required', message: 'mc889_ca_wake requires confirm: true; it can interrupt the WAN.' });
      const login = await requireSession();
      if (login) return login;
      const cliArgs = ['ca-wake', '--yes'];
      if (Array.isArray(args.bands) && args.bands.length) cliArgs.push('--bands', args.bands.join(','));
      if (args.toggle_band) cliArgs.push('--toggle', String(args.toggle_band));
      if (args.restore_original) cliArgs.push('--restore-original');
      return text(parseJson(await runCli(cliArgs, 300000)));
    });

  tool('mc889_nr_lock', 'ZTE MC889 NR band lock',
    'Set the enabled 5G NR band list on the MC889 (goform WAN_PERFORM_NR5G_BAND_LOCK, verified live 2026-12-24 with 38,78 applied to generic/SA/NSA lists, ENDC n78 and PPP unchanged). Hard user rule: n78 is the main WindTre 5G band and must always stay enabled; other bands such as n3 DSS from another BTS can steal the NR leg from n78, so the default is [38, 78]. The 5G leg may re-attach for a few seconds; LTE anchor and PPP are not touched. Requires confirm: true and a specific user request. Read mc889_bands first; restoring a previous list uses this same tool with the old bands.',
    {
      confirm: z.literal(true),
      bands: z.array(z.number().int().min(1).max(99)).min(1).max(21).default([38, 78])
    },
    async (args) => {
      if (args.confirm !== true) return text({ ok: false, error: 'confirm_required', message: 'mc889_nr_lock requires confirm: true.' });
      const bands = Array.isArray(args.bands) && args.bands.length ? args.bands : [38, 78];
      if (!bands.includes(78)) return text({ ok: false, error: 'n78_required', message: 'La n78 deve restare sempre abilitata: includila in bands.' });
      const login = await requireSession();
      if (login) return login;
      return text(parseJson(await runCli(['nr-lock', '--bands', bands.join(','), '--json', '--yes'], 60000)));
    });

  tool('mc889_get', 'ZTE MC889 goform fields',
    'Read named goform fields from the ZTE MC889. Sensitive fields (password, PSK, secret, token, IMEI/IMSI, PIN/PUK, GPS) are blocked or redacted by the CLI and cannot be revealed through MCP. Set authenticated=false only for fields the device exposes without login.',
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

  tool('mc889_set', 'ZTE MC889 goform set',
    'Send one authenticated goform SET command to the ZTE MC889 with string parameters (e.g. band/cell lock, network mode, APN, reconnect). Requires confirm=true. LOGIN, LOGOUT, developer login, factory reset and shutdown are blocked. This changes the WAN connection: use only for a change the user explicitly requested, after reading the current value.',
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

  tool('mc889_log', 'ZTE MC889 log',
    'Last lines of the ZTE MC889 device log (/messages) when the firmware exposes it; otherwise returns a clear unavailable error with syslog_mode/debug_level. Requires the cached admin session. Read-only.',
    { lines: z.number().int().min(1).max(1000).default(100) },
    async ({ lines = 100 }) => {
      const login = await requireSession();
      if (login) return login;
      const result = await runCli(['log', '--lines', String(lines)]);
      return text(result.ok
        ? { ok: true, lines, log: result.stdout, sessionFile: result.sessionFile }
        : parseJson(result));
    });

  tool('mc889_reboot', 'ZTE MC889 reboot',
    'Reboot the ZTE MC889 5G CPE. Requires confirm=true and the cached admin session. The whole home internet connection drops until the modem re-registers (typically a few minutes).',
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
