// Ampcom / KeepLink Realtek switch tools for the VivoPC MCP server,
// added 2026-12-24.
//
// These tools wrap the locally installed /usr/local/bin/rtl-switch CLI
// (source versioned in tools/rtl-switch.py) through execFile with an
// argument array: no shell, no password argument, ever. Authentication
// reuses the session saved on VivoPC after the interactive login
// (`rtl-switch <profile> login-test` or the one-time LAN login page);
// when that session is missing or expired the tools return
// login_required instead of prompting. The session cookie is a
// deterministic MD5(username+password), so the session file is
// credential-equivalent and is never returned by these tools.
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import * as z from 'zod/v4';

const execFileAsync = promisify(execFile);
const CLI = process.env.RTL_SWITCH_CLI || '/usr/local/bin/rtl-switch';
const PROFILES = {
  ampcom: { host: '192.168.0.250', label: 'Ampcom WAMJHJ-8125MNG' },
  keeplink: { host: '192.168.0.254', label: 'keepLiNK KP-9000-9XHML-X' }
};
const BLOCKED_SET_PAGES = new Set([
  'login', 'logout', 'user', 'fwug', 'reset', 'config_back', 'reboot', 'save'
]);

function text(value) {
  return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] };
}

function sessionFile(profile) {
  const candidates = [
    process.env[`RTL_SWITCH_${profile.toUpperCase()}_SESSION_FILE`],
    `/home/stefan1578/.cache/rtl-switch/${profile}.json`,
    `/root/.cache/rtl-switch/${profile}.json`
  ].filter(Boolean);
  return candidates.find(file => {
    try { return fs.statSync(file).isFile(); } catch { return false; }
  }) ?? null;
}

async function runCli(profile, args, timeout = 30000) {
  const session = sessionFile(profile);
  const fullArgs = [profile, ...(session ? ['--session-file', session] : ['--no-session']), ...args];
  try {
    const { stdout, stderr } = await execFileAsync(CLI, fullArgs, {
      timeout,
      maxBuffer: 2097152,
      env: { ...process.env }
    });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim(), sessionFile: session };
  } catch (error) {
    return {
      ok: false,
      stdout: (error?.stdout ?? '').toString().trim(),
      stderr: (error?.stderr ?? '').toString().trim(),
      error: error?.message ?? 'rtl-switch failed',
      sessionFile: session
    };
  }
}

function parseJson(profile, result) {
  if (!result.ok) {
    const message = result.stderr.replace(/^Errore:\s*/, '') || result.error;
    const loginRequired = /nessuna sessione|sessione .* scaduta|login/i.test(message);
    return {
      ok: false,
      profile,
      host: PROFILES[profile].host,
      error: loginRequired ? 'login_required' : message,
      message: loginRequired
        ? `Sessione amministrativa ${profile} assente o scaduta. Serve un nuovo login interattivo sul VivoPC (pagina di login monouso sulla LAN o \`rtl-switch ${profile} login-test --username Stefan1578\`); non inviare la password in chat o come argomento MCP. Dettaglio: ${message}`
        : message,
      sessionFile: result.sessionFile
    };
  }
  try {
    return { ok: true, data: JSON.parse(result.stdout), sessionFile: result.sessionFile };
  } catch {
    return { ok: true, data: result.stdout, sessionFile: result.sessionFile };
  }
}

const profileSchema = z.enum(['ampcom', 'keeplink']);
const pageSchema = z.string().regex(/^[A-Za-z0-9_./-]+(\.cgi)?(\?[A-Za-z0-9_=&-]+)?$/).max(120);

export function addSwitchTools(server, audit = async () => {}) {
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

  tool('switch_status', 'Realtek switch status',
    'System information of the Ampcom WAMJHJ-8125MNG (192.168.0.250) or keepLiNK KP-9000-9XHML-X (192.168.0.254): model, MAC, IP/netmask/gateway, firmware/hardware where the firmware exposes them, and per-port link state on Ampcom. Read-only; needs the cached admin session for full data.',
    { profile: profileSchema },
    async ({ profile }) => text(parseJson(profile, await runCli(profile, ['status', '--json']))));

  tool('switch_ports', 'Realtek switch ports',
    'Port configuration and actual link state/speed/duplex/flow-control for all 9 ports (8x RJ45 + 1x SFP+) of the selected switch. Read-only; requires the cached admin session.',
    { profile: profileSchema },
    async ({ profile }) => text(parseJson(profile, await runCli(profile, ['ports', '--json']))));

  tool('switch_stats', 'Realtek switch port statistics',
    'Per-port traffic counters (good/bad packets and bytes where exposed) and link state of the selected switch. Read-only; requires the cached admin session.',
    { profile: profileSchema },
    async ({ profile }) => text(parseJson(profile, await runCli(profile, ['stats', '--json']))));

  tool('switch_page', 'Realtek switch CGI page (read)',
    'Read one authenticated CGI page of the selected switch, e.g. menu, vlan?page=static, trunk?page=group, mac?page=fwd_tbl, ip, loop?page=stp_global, igmp?page=dump. Returns title, links, tables and text. Read-only GET; never use logout. Requires the cached admin session.',
    { profile: profileSchema, page: pageSchema },
    async ({ profile, page }) => {
      if (page.replace(/\.cgi.*$/, '') === 'logout') {
        return text({ ok: false, error: 'logout bloccato: chiuderebbe la sessione amministrativa' });
      }
      return text(parseJson(profile, await runCli(profile, ['page', page, '--json'])));
    });

  tool('switch_forms', 'Realtek switch CGI page forms',
    'List the HTML forms of one authenticated CGI page (action, method, field names/types, current values, select options) so a configuration change can be prepared exactly. Password values are never returned. Read-only; requires the cached admin session.',
    { profile: profileSchema, page: pageSchema },
    async ({ profile, page }) => text(parseJson(profile, await runCli(profile, ['forms', page, '--json']))));

  tool('switch_set', 'Realtek switch configuration POST',
    'Send one authenticated configuration POST to a CGI page of the selected switch with form fields (repeat a key by passing it once per value is not supported; use switch_forms first to get exact field names/values, include hidden cmd fields). Requires confirm=true. Blocked pages: login, logout, user (credentials), fwug (firmware), reset (factory default), config_back (restore), reboot and save (dedicated tools). Changes may need switch_save to persist across reboot. Use only for a change the user explicitly requested, after reading current state.',
    {
      profile: profileSchema,
      page: pageSchema,
      fields: z.record(
        z.string().regex(/^[A-Za-z0-9_]{1,64}$/),
        z.string().max(500)
      ),
      confirm: z.literal(true)
    },
    async ({ profile, page, fields }) => {
      const base = page.split('.cgi')[0].split('/').pop();
      if (BLOCKED_SET_PAGES.has(base)) {
        return text({ ok: false, error: `pagina bloccata per set generico: ${base}` });
      }
      const entries = Object.entries(fields);
      if (entries.length === 0 || entries.length > 60) {
        return text({ ok: false, error: 'servono da 1 a 60 campi' });
      }
      const args = ['set', page, ...entries.map(([key, value]) => `${key}=${value}`), '--yes', '--json'];
      return text(parseJson(profile, await runCli(profile, args)));
    });

  tool('switch_save', 'Realtek switch save configuration',
    'Persist the running configuration of the selected switch to flash (save.cgi), so changes survive a reboot. Requires confirm=true and the cached admin session.',
    { profile: profileSchema, confirm: z.literal(true) },
    async ({ profile }) => text(parseJson(profile, await runCli(profile, ['save', '--yes', '--json']))));

  tool('switch_reboot', 'Realtek switch reboot',
    'Reboot the selected switch. Requires confirm=true and the cached admin session. All traffic through the switch drops until it comes back; unsaved configuration changes are lost.',
    { profile: profileSchema, confirm: z.literal(true) },
    async ({ profile }) => text(parseJson(profile, await runCli(profile, ['reboot', '--yes', '--json']))));
}
