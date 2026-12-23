// Extra tools for the VivoPC MCP server, added 2026-12-23.
// Read-only diagnostics plus a few explicit actions (Wake-on-LAN, iperf3
// server). No shell is involved: every external command runs through
// execFile with an argument array, and inputs are validated by schema.
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import net from 'node:net';
import dgram from 'node:dgram';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import Database from 'better-sqlite3';
import * as z from 'zod/v4';

const execFileAsync = promisify(execFile);
const LAN_HOST = /^192\.168\.0\.(?:[1-9]\d?|1\d\d|2[0-4]\d|25[0-4])$/;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*\.?$/;
let iperfServer = null;

function text(value) {
  return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] };
}

async function run(command, args, timeout = 20000, maxBuffer = 262144) {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, { timeout, maxBuffer });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim() };
  } catch (error) {
    return {
      ok: false,
      stdout: (error?.stdout ?? '').toString().trim(),
      stderr: (error?.stderr ?? '').toString().trim(),
      error: error?.message ?? 'command failed'
    };
  }
}

function tcpProbe(host, port, timeoutMs = 900) {
  return new Promise(resolve => {
    const started = Date.now();
    const socket = net.createConnection({ host, port });
    let done = false;
    const finish = (open, reason) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ port, open, elapsedMs: Date.now() - started, reason });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true, 'connected'));
    socket.once('timeout', () => finish(false, 'timeout'));
    socket.once('error', error => finish(false, error.code ?? 'error'));
  });
}

async function readTrim(file) {
  try { return (await fsPromises.readFile(file, 'utf8')).trim(); } catch { return null; }
}

export function addExtraTools(server, audit = async () => {}) {
  const tool = (name, title, description, inputSchema, handler) => {
    server.registerTool(name, { title, description, inputSchema }, async args => {
      const started = Date.now();
      try {
        const result = await handler(args ?? {});
        await audit(name, 'completed', Date.now() - started);
        return result;
      } catch (error) {
        await audit(name, 'failed', Date.now() - started);
        return text({ error: error?.message ?? 'unknown error' });
      }
    });
  };

  tool('system_info', 'VivoPC system information',
    'Hostname, OS, kernel, CPU, memory, load, uptime and clock of VivoPC. Read-only.',
    {},
    async () => {
      const osRelease = await readTrim('/etc/os-release');
      const pretty = osRelease?.match(/^PRETTY_NAME="?([^"\n]+)"?/m)?.[1] ?? null;
      const cpus = os.cpus();
      return text({
        hostname: os.hostname(),
        os: pretty,
        platform: os.platform(),
        kernel: os.release(),
        arch: os.arch(),
        uptimeSeconds: Math.round(os.uptime()),
        loadAverage: os.loadavg(),
        cpu: { model: cpus[0]?.model ?? null, cores: cpus.length },
        memory: { totalBytes: os.totalmem(), freeBytes: os.freemem() },
        nodeVersion: process.version,
        time: new Date().toISOString(),
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone
      });
    });

  tool('disk_usage', 'Disk usage',
    'Filesystem usage for all mounted filesystems on VivoPC. Read-only.',
    {},
    async () => {
      const result = await run('df', ['-h', '-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'overlay']);
      return text(result.stdout || result);
    });

  tool('block_devices', 'Block devices',
    'Disks, partitions, sizes, filesystems and mountpoints on VivoPC (lsblk). Read-only.',
    {},
    async () => {
      const result = await run('lsblk', ['-J', '-o', 'NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,ROTA,TRAN']);
      try { return text(JSON.parse(result.stdout)); } catch { return text(result); }
    });

  tool('memory_info', 'Memory details',
    'Parsed /proc/meminfo of VivoPC in megabytes. Read-only.',
    {},
    async () => {
      const raw = await readTrim('/proc/meminfo');
      const values = {};
      for (const line of (raw ?? '').split('\n')) {
        const match = line.match(/^(\w+):\s+(\d+)\s*kB/);
        if (match) values[match[1]] = Math.round(Number(match[2]) / 1024);
      }
      return text({ unit: 'MB', ...values });
    });

  tool('thermal_info', 'Temperatures',
    'Thermal zones and hwmon temperature sensors of VivoPC, when exposed. Read-only.',
    {},
    async () => {
      const zones = [];
      for (const base of ['/sys/class/thermal', '/sys/class/hwmon']) {
        let entries = [];
        try { entries = await fsPromises.readdir(base); } catch { continue; }
        for (const entry of entries) {
          const dir = path.join(base, entry);
          const type = await readTrim(path.join(dir, 'type')) ?? await readTrim(path.join(dir, 'name'));
          let files = [];
          try { files = await fsPromises.readdir(dir); } catch { continue; }
          for (const file of files.filter(name => /^temp\d+_input$/.test(name))) {
            const raw = await readTrim(path.join(dir, file));
            const label = await readTrim(path.join(dir, file.replace('_input', '_label')));
            if (raw !== null) zones.push({ source: `${entry}/${file}`, type, label, celsius: Number(raw) / 1000 });
          }
        }
      }
      return text({ count: zones.length, sensors: zones });
    });

  tool('network_interfaces', 'Network interfaces',
    'Interfaces of VivoPC with addresses, state, negotiated speed and duplex. Read-only.',
    {},
    async () => {
      // No netlink here: the systemd unit restricts address families, so
      // `ip` and os.networkInterfaces cannot open their sockets. Sysfs plus
      // an ioctl through python3 gives the same picture.
      const script = [
        'import socket, fcntl, struct, os, json',
        'result = {}',
        'for name in sorted(os.listdir("/sys/class/net")):',
        '    addresses = []',
        '    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)',
        '    try:',
        '        packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))',
        '        addresses.append(socket.inet_ntoa(packed[20:24]))',
        '    except OSError:',
        '        pass',
        '    result[name] = addresses',
        'print(json.dumps(result))'
      ].join('\n');
      const addrResult = await run('python3', ['-c', script], 15000, 65536);
      let addresses = {};
      try { addresses = JSON.parse(addrResult.stdout); } catch { /* sysfs only */ }
      let names = [];
      try { names = await fsPromises.readdir('/sys/class/net'); } catch { names = Object.keys(addresses); }
      const enriched = [];
      for (const name of names.sort()) {
        enriched.push({
          name,
          state: await readTrim(`/sys/class/net/${name}/operstate`),
          mac: await readTrim(`/sys/class/net/${name}/address`),
          mtu: Number(await readTrim(`/sys/class/net/${name}/mtu`)) || null,
          speedMbps: Number(await readTrim(`/sys/class/net/${name}/speed`)) || null,
          duplex: await readTrim(`/sys/class/net/${name}/duplex`),
          addresses: addresses[name] ?? []
        });
      }
      return text(enriched);
    });

  tool('routes_info', 'Routing table',
    'IP routes and default gateway of VivoPC, parsed from /proc/net/route. Read-only.',
    {},
    async () => {
      const raw = await readTrim('/proc/net/route');
      const hexToIp = hex => [6, 4, 2, 0].map(i => parseInt(hex.slice(i, i + 2), 16)).join('.');
      const routes = (raw ?? '').split('\n').slice(1).filter(Boolean).map(line => {
        const [iface, destination, gateway, flags, , , metric, mask] = line.split(/\s+/);
        return {
          interface: iface,
          destination: hexToIp(destination),
          gateway: hexToIp(gateway),
          mask: hexToIp(mask),
          metric: Number(metric),
          flags
        };
      });
      return text({ defaultGateway: routes.find(route => route.destination === '0.0.0.0')?.gateway ?? null, routes });
    });

  tool('arp_table', 'ARP / neighbor table',
    'Neighbor table of VivoPC from /proc/net/arp: IP, MAC and interface for known LAN hosts. Read-only.',
    {},
    async () => {
      const raw = await readTrim('/proc/net/arp');
      const entries = (raw ?? '').split('\n').slice(1).filter(Boolean).map(line => {
        const [ip, hwType, flags, mac, mask, device] = line.split(/\s+/);
        return { ip, mac, device, flags, complete: flags === '0x2' };
      });
      return text({ count: entries.length, entries });
    });

  tool('listening_ports', 'Listening ports',
    'TCP and UDP sockets listening on VivoPC, with owning process when visible. Read-only.',
    {},
    async () => {
      const result = await run('ss', ['-ltnupH']);
      return text(result.stdout || result);
    });

  tool('top_processes', 'Top processes',
    'Processes on VivoPC sorted by CPU or memory use. Read-only.',
    {
      sortBy: z.enum(['cpu', 'memory']).default('cpu'),
      limit: z.number().int().min(1).max(50).default(15)
    },
    async ({ sortBy = 'cpu', limit = 15 }) => {
      const sort = sortBy === 'memory' ? '-%mem' : '-%cpu';
      const result = await run('ps', ['-eo', 'pid,ppid,user,%cpu,%mem,etime,comm', `--sort=${sort}`]);
      const lines = result.stdout.split('\n').slice(0, limit + 1);
      return text(lines.join('\n'));
    });

  tool('process_info', 'Process details',
    'State, memory, threads and runtime of one process on VivoPC by PID. Read-only.',
    { pid: z.number().int().min(1).max(4194304) },
    async ({ pid }) => {
      const status = await readTrim(`/proc/${pid}/status`);
      if (!status) return text({ error: `No process with PID ${pid}` });
      const fields = {};
      for (const line of status.split('\n')) {
        const match = line.match(/^(\w+):\s+(.*)$/);
        if (match && ['Name', 'State', 'PPid', 'Uid', 'VmRSS', 'VmSize', 'Threads'].includes(match[1])) {
          fields[match[1]] = match[2];
        }
      }
      return text({ pid, ...fields });
    });

  tool('systemd_status', 'Systemd service status',
    'Status of one systemd unit on VivoPC, or the list of failed units when no unit is given. Read-only.',
    { unit: z.string().regex(/^[A-Za-z0-9@_.\-]{1,80}$/).optional() },
    async ({ unit }) => {
      if (!unit) {
        const failed = await run('systemctl', ['--failed', '--no-pager', '--plain']);
        const running = await run('systemctl', ['list-units', '--type=service', '--state=running', '--no-pager', '--plain', '--no-legend']);
        return text({
          failed: failed.stdout,
          runningServices: running.stdout ? running.stdout.split('\n').length : 0
        });
      }
      const result = await run('systemctl', ['show', unit, '-p', 'Id,Description,ActiveState,SubState,MainPID,ExecMainStatus,ActiveEnterTimestamp,NRestarts']);
      return text(result.stdout || result);
    });

  tool('journal_logs', 'Journal logs',
    'Recent journal lines for one systemd unit on VivoPC. Read-only.',
    {
      unit: z.string().regex(/^[A-Za-z0-9@_.\-]{1,80}$/),
      lines: z.number().int().min(1).max(200).default(50),
      priority: z.enum(['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']).optional()
    },
    async ({ unit, lines = 50, priority }) => {
      const args = ['-u', unit, '-n', String(lines), '--no-pager', '-o', 'short-iso'];
      if (priority) args.push('-p', priority);
      const result = await run('journalctl', args, 30000, 524288);
      return text(result.stdout || result.stderr || result);
    });

  tool('docker_stats', 'Docker container stats',
    'Live CPU, memory, network and block IO per running Docker container on VivoPC. Read-only.',
    {},
    async () => {
      const result = await run('docker', ['stats', '--no-stream', '--format', '{{json .}}'], 30000);
      const rows = result.stdout.split('\n').filter(Boolean).map(line => {
        try { return JSON.parse(line); } catch { return { raw: line }; }
      });
      return text({ count: rows.length, containers: rows });
    });

  tool('docker_images', 'Docker images and disk use',
    'Docker images on VivoPC and Docker disk usage summary. Read-only.',
    {},
    async () => {
      const images = await run('docker', ['images', '--format', '{{json .}}'], 30000);
      const usage = await run('docker', ['system', 'df'], 30000);
      const rows = images.stdout.split('\n').filter(Boolean).map(line => {
        try { return JSON.parse(line); } catch { return { raw: line }; }
      });
      return text({ images: rows, diskUsage: usage.stdout });
    });

  tool('tailscale_status', 'Tailscale status',
    'Tailnet state from VivoPC: this node, peers, online state and traffic counters. Read-only.',
    {},
    async () => {
      const result = await run('tailscale', ['status', '--json'], 30000, 1048576);
      try {
        const data = JSON.parse(result.stdout);
        const peers = Object.values(data.Peer ?? {}).map(peer => ({
          hostname: peer.HostName,
          dnsName: peer.DNSName,
          os: peer.OS,
          online: peer.Online,
          active: peer.Active,
          relay: peer.Relay,
          rxBytes: peer.RxBytes,
          txBytes: peer.TxBytes,
          lastSeen: peer.LastSeen
        }));
        return text({
          backendState: data.BackendState,
          self: {
            hostname: data.Self?.HostName,
            dnsName: data.Self?.DNSName,
            online: data.Self?.Online,
            tailscaleIps: data.Self?.TailscaleIPs
          },
          peerCount: peers.length,
          peers
        });
      } catch { return text(result); }
    });

  tool('cron_and_timers', 'Cron jobs and systemd timers',
    'Root crontab, /etc/cron.d entries and systemd timers on VivoPC. Read-only.',
    {},
    async () => {
      const crontab = await run('crontab', ['-l']);
      let cronD = [];
      try { cronD = await fsPromises.readdir('/etc/cron.d'); } catch { /* none */ }
      const timers = await run('systemctl', ['list-timers', '--all', '--no-pager', '--plain']);
      return text({
        rootCrontab: crontab.ok ? crontab.stdout : null,
        cronD,
        systemdTimers: timers.stdout
      });
    });

  tool('package_updates', 'Pending package updates',
    'Upgradable apt packages on VivoPC from the local cache. Does not refresh or install anything. Read-only.',
    { limit: z.number().int().min(1).max(200).default(50) },
    async ({ limit = 50 }) => {
      const result = await run('apt', ['list', '--upgradable'], 60000, 524288);
      const lines = result.stdout.split('\n').filter(line => line.includes('/'));
      return text({ count: lines.length, packages: lines.slice(0, limit) });
    });

  tool('installed_tools', 'Installed tool versions',
    'Which common command line tools exist on VivoPC and their versions. Read-only.',
    {},
    async () => {
      const candidates = [
        ['node', ['--version']], ['python3', ['--version']], ['docker', ['--version']],
        ['git', ['--version']], ['iperf3', ['--version']], ['tailscale', ['version']],
        ['ffmpeg', ['-version']], ['curl', ['--version']], ['wget', ['--version']],
        ['rsync', ['--version']], ['sqlite3', ['--version']], ['adb', ['version']]
      ];
      const tools = {};
      for (const [name, args] of candidates) {
        const result = await run(name, args, 10000, 16384);
        tools[name] = result.ok ? (result.stdout || result.stderr).split('\n')[0] : null;
      }
      return text(tools);
    });

  tool('usb_pci_devices', 'USB and PCI devices',
    'USB and PCI device lists of VivoPC. Read-only.',
    {},
    async () => {
      const usb = await run('lsusb', []);
      const pci = await run('lspci', []);
      return text({ usb: usb.stdout || null, pci: pci.stdout || null });
    });

  tool('file_hash', 'File hash',
    'SHA-256 (or SHA-512/MD5) of a file on VivoPC, streamed so large files are fine. Read-only.',
    {
      path: z.string().min(1).max(1024),
      algorithm: z.enum(['sha256', 'sha512', 'md5']).default('sha256')
    },
    async ({ path: filePath, algorithm = 'sha256' }) => {
      const stat = await fsPromises.stat(filePath);
      if (!stat.isFile()) return text({ error: 'Not a regular file' });
      const hash = crypto.createHash(algorithm);
      await new Promise((resolve, reject) => {
        const stream = fs.createReadStream(filePath);
        stream.on('data', chunk => hash.update(chunk));
        stream.on('end', resolve);
        stream.on('error', reject);
      });
      return text({ path: filePath, sizeBytes: stat.size, algorithm, digest: hash.digest('hex') });
    });

  tool('directory_size', 'Directory size breakdown',
    'Total size of a directory on VivoPC and its largest immediate subdirectories. Read-only.',
    {
      path: z.string().min(1).max(1024),
      limit: z.number().int().min(1).max(50).default(15)
    },
    async ({ path: dirPath, limit = 15 }) => {
      const result = await run('du', ['-h', '--max-depth=1', dirPath], 120000, 524288);
      const lines = result.stdout.split('\n').filter(Boolean);
      const total = lines.find(line => line.endsWith(`\t${dirPath}`)) ?? lines[lines.length - 1] ?? null;
      const children = lines.filter(line => line !== total)
        .map(line => {
          const [size, ...rest] = line.split('\t');
          return { size, path: rest.join('\t') };
        })
        .sort((a, b) => parseSize(b.size) - parseSize(a.size))
        .slice(0, limit);
      return text({ path: dirPath, total, largestChildren: children });
    });

  tool('find_large_files', 'Find large files',
    'Largest files under a directory on VivoPC above a size threshold. Read-only.',
    {
      path: z.string().min(1).max(1024),
      minSizeMB: z.number().int().min(1).max(102400).default(100),
      limit: z.number().int().min(1).max(100).default(25)
    },
    async ({ path: dirPath, minSizeMB = 100, limit = 25 }) => {
      const result = await run('find', [dirPath, '-xdev', '-type', 'f', '-size', `+${minSizeMB}M`, '-printf', '%s\t%p\n'], 120000, 1048576);
      const files = result.stdout.split('\n').filter(Boolean)
        .map(line => {
          const tab = line.indexOf('\t');
          return { sizeBytes: Number(line.slice(0, tab)), path: line.slice(tab + 1) };
        })
        .sort((a, b) => b.sizeBytes - a.sizeBytes)
        .slice(0, limit);
      return text({ path: dirPath, minSizeMB, count: files.length, files });
    });

  tool('archive_list', 'List archive contents',
    'Entries inside a zip, tar, tar.gz or tar.xz archive on VivoPC without extracting it. Read-only.',
    {
      path: z.string().min(1).max(1024),
      limit: z.number().int().min(1).max(500).default(100)
    },
    async ({ path: archivePath, limit = 100 }) => {
      const script = [
        'import sys, zipfile, tarfile, json',
        'p, limit = sys.argv[1], int(sys.argv[2])',
        'names = []',
        'if zipfile.is_zipfile(p):',
        '    names = zipfile.ZipFile(p).namelist()',
        'elif tarfile.is_tarfile(p):',
        '    names = tarfile.open(p).getnames()',
        'else:',
        '    print(json.dumps({"error": "Unsupported archive format"})); sys.exit(0)',
        'print(json.dumps({"count": len(names), "entries": names[:limit]}))'
      ].join('\n');
      const result = await run('python3', ['-c', script, archivePath, String(limit)], 60000, 524288);
      try { return text(JSON.parse(result.stdout)); } catch { return text(result); }
    });

  tool('sqlite_query', 'Read-only SQLite query',
    'Runs one SELECT (or WITH ... SELECT) query against a SQLite database file on VivoPC, opened read-only.',
    {
      path: z.string().min(1).max(1024),
      query: z.string().min(1).max(4000),
      limit: z.number().int().min(1).max(500).default(100)
    },
    async ({ path: dbPath, query, limit = 100 }) => {
      const cleaned = query.trim().replace(/;\s*$/, '');
      if (!/^(select|with)\b/i.test(cleaned) || cleaned.includes(';')) {
        return text({ error: 'Only a single SELECT query is allowed' });
      }
      const db = new Database(dbPath, { readonly: true, fileMustExist: true });
      try {
        const rows = db.prepare(cleaned).all();
        return text({ count: rows.length, rows: rows.slice(0, limit) });
      } finally {
        db.close();
      }
    });

  tool('git_info', 'Git repository info',
    'Branch, working tree status and recent commits of a git repository on VivoPC. Read-only.',
    {
      path: z.string().min(1).max(1024),
      commits: z.number().int().min(1).max(30).default(5)
    },
    async ({ path: repoPath, commits = 5 }) => {
      const status = await run('git', ['-C', repoPath, 'status', '--short', '--branch']);
      if (!status.ok) return text({ error: status.stderr || 'Not a git repository' });
      const log = await run('git', ['-C', repoPath, 'log', '--oneline', `-${commits}`]);
      const remote = await run('git', ['-C', repoPath, 'remote', '-v']);
      return text({
        path: repoPath,
        status: status.stdout,
        recentCommits: log.stdout ? log.stdout.split('\n') : [],
        remotes: remote.stdout ? remote.stdout.split('\n') : []
      });
    });

  tool('json_file_query', 'Query a JSON file',
    'Reads a JSON file on VivoPC and returns the value at a dotted key path, or the top-level keys. Read-only.',
    {
      path: z.string().min(1).max(1024),
      key: z.string().max(512).optional()
    },
    async ({ path: filePath, key }) => {
      const stat = await fsPromises.stat(filePath);
      if (stat.size > 16 * 1024 * 1024) return text({ error: 'File larger than 16 MB' });
      const data = JSON.parse(await fsPromises.readFile(filePath, 'utf8'));
      if (!key) {
        return text({
          type: Array.isArray(data) ? 'array' : typeof data,
          keys: data && typeof data === 'object' ? Object.keys(data).slice(0, 100) : null,
          length: Array.isArray(data) ? data.length : undefined
        });
      }
      let value = data;
      for (const part of key.split('.')) {
        if (value === null || typeof value !== 'object' || !(part in value)) {
          return text({ error: `Key not found: ${key}` });
        }
        value = value[part];
      }
      const rendered = JSON.stringify(value);
      return text(rendered && rendered.length > 8000 ? { truncated: true, preview: rendered.slice(0, 8000) } : value);
    });

  tool('wol_wake', 'Wake-on-LAN',
    'Sends a Wake-on-LAN magic packet to a MAC address on the home LAN broadcast.',
    {
      mac: z.string().regex(/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/),
      broadcast: z.string().regex(LAN_HOST).default('192.168.0.255'),
      port: z.number().int().min(1).max(65535).default(9)
    },
    async ({ mac, broadcast = '192.168.0.255', port = 9 }) => {
      const bytes = mac.split(/[:-]/).map(part => parseInt(part, 16));
      const packet = Buffer.alloc(102, 0xff);
      for (let i = 0; i < 16; i++) Buffer.from(bytes).copy(packet, 6 + i * 6);
      const socket = dgram.createSocket('udp4');
      await new Promise((resolve, reject) => {
        socket.bind(() => {
          socket.setBroadcast(true);
          socket.send(packet, port, broadcast, error => {
            socket.close();
            if (error) reject(error); else resolve();
          });
        });
      });
      return text({ sent: true, mac, broadcast, port });
    });

  tool('lan_sweep', 'LAN ping sweep',
    'Pings every address in 192.168.0.0/24 from VivoPC and lists the hosts that answer ICMP. Read-only.',
    { timeoutMs: z.number().int().min(200).max(3000).default(1000) },
    async ({ timeoutMs = 1000 }) => {
      const started = Date.now();
      const hosts = Array.from({ length: 254 }, (_, i) => `192.168.0.${i + 1}`);
      const alive = [];
      let index = 0;
      const worker = async () => {
        while (index < hosts.length) {
          const host = hosts[index++];
          const result = await run('ping', ['-n', '-c', '1', '-W', String(Math.ceil(timeoutMs / 1000)), host], timeoutMs + 2000, 4096);
          if (result.ok) {
            const time = result.stdout.match(/time[=<]([\d.]+) ms/)?.[1];
            alive.push({ host, timeMs: time ? Number(time) : null });
          }
        }
      };
      await Promise.all(Array.from({ length: 64 }, worker));
      alive.sort((a, b) => Number(a.host.split('.')[3]) - Number(b.host.split('.')[3]));
      return text({ checked: hosts.length, aliveCount: alive.length, alive, elapsedMs: Date.now() - started });
    });

  tool('tcp_port_scan', 'TCP port scan of a LAN host',
    'Checks which of the given TCP ports are open on one home-LAN host. Read-only.',
    {
      host: z.string().regex(LAN_HOST),
      ports: z.array(z.number().int().min(1).max(65535)).min(1).max(64)
    },
    async ({ host, ports }) => {
      const results = await Promise.all(ports.map(port => tcpProbe(host, port)));
      return text({ host, open: results.filter(r => r.open).map(r => r.port), results });
    });

  tool('tls_certificate_check', 'TLS certificate check',
    'Certificate subject, issuer, validity dates and days left for a TLS host and port. Read-only.',
    {
      host: z.string().regex(HOSTNAME),
      port: z.number().int().min(1).max(65535).default(443)
    },
    async ({ host, port = 443 }) => new Promise(resolve => {
      const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
        const cert = socket.getPeerCertificate();
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        resolve(text({
          host,
          port,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? null,
          subject: cert.subject,
          issuer: cert.issuer,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysLeft: validTo ? Math.floor((validTo - Date.now()) / 86400000) : null,
          subjectAltName: cert.subjectaltname ?? null
        }));
        socket.end();
      });
      socket.once('timeout', () => { socket.destroy(); resolve(text({ host, port, error: 'timeout' })); });
      socket.once('error', error => resolve(text({ host, port, error: error.message })));
    }));

  tool('http_probe', 'HTTP probe',
    'Status, headers, timing and a short body preview for an http or https URL, without following redirects.',
    {
      url: z.string().url().max(2048),
      method: z.enum(['GET', 'HEAD']).default('GET')
    },
    async ({ url, method = 'GET' }) => {
      const parsed = new URL(url);
      if (!['http:', 'https:'].includes(parsed.protocol)) return text({ error: 'Only http and https URLs' });
      const started = Date.now();
      const response = await fetch(url, {
        method,
        redirect: 'manual',
        signal: AbortSignal.timeout(15000),
        headers: { 'user-agent': 'vivo-mcp http_probe' }
      });
      const headers = {};
      response.headers.forEach((value, key) => { headers[key] = value; });
      let bodyPreview = null;
      if (method === 'GET') {
        const body = await response.text();
        bodyPreview = body.slice(0, 500);
      }
      return text({
        url,
        status: response.status,
        statusText: response.statusText,
        elapsedMs: Date.now() - started,
        headers,
        bodyPreview
      });
    });

  tool('dns_full_lookup', 'Full DNS lookup',
    'A, AAAA, CNAME, MX, TXT, NS and SOA records for a hostname in one call. Read-only.',
    { hostname: z.string().regex(HOSTNAME) },
    async ({ hostname }) => {
      const types = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA'];
      const records = {};
      await Promise.all(types.map(async type => {
        try { records[type] = await dns.resolve(hostname, type); }
        catch (error) { records[type] = { error: error.code ?? error.message }; }
      }));
      return text({ hostname, records });
    });

  tool('public_ip', 'Public IP address',
    'Public IP address of the home connection as seen from VivoPC, trying several echo services.',
    {},
    async () => {
      const providers = [
        'https://ifconfig.me/ip',
        'https://api.ipify.org',
        'https://icanhazip.com',
        'https://checkip.amazonaws.com'
      ];
      const attempts = [];
      for (const url of providers) {
        try {
          const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
          const body = (await response.text()).trim();
          if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(body)) {
            return text({ publicIp: body, source: url });
          }
          attempts.push({ url, error: `unexpected response: ${body.slice(0, 80)}` });
        } catch (error) {
          attempts.push({ url, error: error.message });
        }
      }
      return text({ error: 'All public IP providers failed', attempts });
    });

  tool('iperf_client', 'iperf3 client test',
    'Runs an iperf3 throughput test from VivoPC to an iperf3 server on the LAN and returns the measured bitrate.',
    {
      host: z.string().regex(LAN_HOST),
      port: z.number().int().min(1).max(65535).default(5201),
      durationSeconds: z.number().int().min(3).max(30).default(10),
      streams: z.number().int().min(1).max(8).default(4),
      reverse: z.boolean().default(false)
    },
    async ({ host, port = 5201, durationSeconds = 10, streams = 4, reverse = false }) => {
      const args = ['-c', host, '-p', String(port), '-t', String(durationSeconds), '-P', String(streams), '-J'];
      if (reverse) args.push('-R');
      const result = await run('iperf3', args, (durationSeconds + 20) * 1000, 1048576);
      try {
        const data = JSON.parse(result.stdout);
        const received = data.end?.sum_received;
        const sent = data.end?.sum_sent;
        return text({
          host,
          port,
          reverse,
          streams,
          durationSeconds,
          receivedBitsPerSecond: received?.bits_per_second ?? null,
          sentBitsPerSecond: sent?.bits_per_second ?? null,
          retransmits: sent?.retransmits ?? null,
          error: data.error ?? null
        });
      } catch {
        return text({ host, port, error: result.stderr || result.error || 'iperf3 failed' });
      }
    });

  tool('iperf_server', 'iperf3 server control',
    'Starts, stops or reports an iperf3 server on VivoPC bound to its LAN address, for throughput tests from other devices.',
    {
      action: z.enum(['start', 'stop', 'status']),
      port: z.number().int().min(1).max(65535).default(5201)
    },
    async ({ action, port = 5201 }) => {
      if (action === 'status') {
        return text({ running: Boolean(iperfServer && !iperfServer.killed), pid: iperfServer?.pid ?? null });
      }
      if (action === 'stop') {
        if (iperfServer) { iperfServer.kill('SIGTERM'); iperfServer = null; }
        return text({ stopped: true });
      }
      if (iperfServer && !iperfServer.killed) {
        return text({ alreadyRunning: true, pid: iperfServer.pid });
      }
      iperfServer = spawn('iperf3', ['-s', '-B', '192.168.0.40', '-p', String(port)], { stdio: 'ignore' });
      iperfServer.unref();
      iperfServer.once('exit', () => { iperfServer = null; });
      await new Promise(resolve => setTimeout(resolve, 800));
      const probe = await tcpProbe('192.168.0.40', port, 1500);
      return text({ started: probe.open, pid: iperfServer?.pid ?? null, bind: '192.168.0.40', port });
    });

  tool('home_assistant_states', 'Home Assistant states',
    'Entity states from Home Assistant, optionally filtered by domain or one entity. Needs HA_URL and HA_TOKEN in the service environment. Read-only.',
    {
      domain: z.string().regex(/^[a-z0-9_]{1,40}$/).optional(),
      entityId: z.string().regex(/^[a-z0-9_]+\.[a-z0-9_]+$/).optional(),
      limit: z.number().int().min(1).max(200).default(50)
    },
    async ({ domain, entityId, limit = 50 }) => {
      const haUrl = process.env.HA_URL || 'http://homeassistant.local:8123';
      const haToken = process.env.HA_TOKEN || '';
      if (!haToken) return text({ error: 'HA_TOKEN non configurato nelle variabili di ambiente' });
      const endpoint = entityId ? `/api/states/${entityId}` : '/api/states';
      const response = await fetch(`${haUrl}${endpoint}`, {
        headers: { Authorization: `Bearer ${haToken}` },
        signal: AbortSignal.timeout(15000)
      });
      const data = await response.json();
      if (entityId || !Array.isArray(data)) return text({ status: response.status, data });
      const filtered = domain ? data.filter(item => item.entity_id?.startsWith(`${domain}.`)) : data;
      return text({
        count: filtered.length,
        entities: filtered.slice(0, limit).map(item => ({
          entityId: item.entity_id,
          state: item.state,
          friendlyName: item.attributes?.friendly_name ?? null,
          lastChanged: item.last_changed
        }))
      });
    });

  tool('device_health_check', 'Composite device health check',
    'One-call health check for a LAN device: ICMP ping, TCP ports and an optional HTTP URL.',
    {
      host: z.string().regex(LAN_HOST),
      ports: z.array(z.number().int().min(1).max(65535)).max(16).default([]),
      httpUrl: z.string().url().max(2048).optional()
    },
    async ({ host, ports = [], httpUrl }) => {
      const ping = await run('ping', ['-n', '-c', '3', '-W', '1', host], 8000, 8192);
      const loss = ping.stdout.match(/(\d+)% packet loss/)?.[1];
      const avg = ping.stdout.match(/= [\d.]+\/([\d.]+)\//)?.[1];
      const tcp = await Promise.all(ports.map(port => tcpProbe(host, port)));
      let http = null;
      if (httpUrl) {
        try {
          const started = Date.now();
          const response = await fetch(httpUrl, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
          http = { status: response.status, elapsedMs: Date.now() - started };
        } catch (error) {
          http = { error: error.message };
        }
      }
      return text({
        host,
        ping: { reachable: ping.ok, packetLossPercent: loss ? Number(loss) : null, avgMs: avg ? Number(avg) : null },
        tcp,
        http,
        checkedAt: new Date().toISOString()
      });
    });
}

function parseSize(size) {
  const match = String(size).match(/^([\d.]+)([KMGT]?)/);
  if (!match) return 0;
  const factor = { '': 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 }[match[2]];
  return Number(match[1]) * factor;
}
