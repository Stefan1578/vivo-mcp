import fs from 'node:fs';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const OWNER = process.env.GH_OWNER || 'Stefan1578';
const REPO = process.env.GH_REPO || 'vivo-mcp';
const GH_TOKEN = process.env.GH_TOKEN;
const GH_API = 'https://api.github.com';
const MCP_URL = process.env.VIVO_MCP_URL || 'http://127.0.0.1:8765/mcp';
const TOKEN_FILE = process.env.MCP_TOKEN_FILE || '/etc/vivo-mcp/bearer.token';
const POLL_MS = Math.max(3000, Number(process.env.POLL_MS || 5000));
const PREFIX = '[VIVO-MCP]';
const ALLOWED_TOOLS = new Set([
  'ping', 'ping_host', 'net_check', 'dns_lookup', 'network_inventory',
  'ssh_exec', 'ssh_run', 'diagnose_device', 'http_check',
  'adb_devices', 'adb_connect', 'adb_read', 'service_control', 'audit_read',
  'memory_set', 'memory_get', 'memory_list_keys', 'memory_add_note',
  'memory_search_notes', 'web_search', 'web_open', 'news_search', 'github_search'
]);

if (!GH_TOKEN || GH_TOKEN.length < 20) throw new Error('GH_TOKEN is missing or invalid');
const mcpToken = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
if (mcpToken.length < 64) throw new Error('Vivo MCP bearer token is missing or invalid');

const ghHeaders = {
  Authorization: `Bearer ${GH_TOKEN}`,
  Accept: 'application/vnd.github+json',
  'X-GitHub-Api-Version': '2022-11-28',
  'User-Agent': 'vivo-mcp-github-queue/1.0'
};

async function gh(path, options = {}) {
  const response = await fetch(`${GH_API}${path}`, {
    ...options,
    headers: { ...ghHeaders, ...(options.headers || {}), ...(options.body ? { 'Content-Type': 'application/json' } : {}) },
    signal: AbortSignal.timeout(15000)
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`GitHub API ${response.status}: ${text.slice(0, 800)}`);
  return text ? JSON.parse(text) : null;
}

const client = new Client({ name: 'vivo-mcp-github-queue', version: '1.0.0' });
const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), {
  requestInit: { headers: { Authorization: `Bearer ${mcpToken}` } }
});

await client.connect(transport);
const listed = await client.listTools();
const available = new Set(listed.tools.map(tool => tool.name));
console.log(`Connected to Vivo MCP; ${available.size} tools discovered.`);

async function completeIssue(issue, message) {
  await gh(`/repos/${OWNER}/${REPO}/issues/${issue.number}/comments`, {
    method: 'POST', body: JSON.stringify({ body: message.slice(0, 60000) })
  });
  await gh(`/repos/${OWNER}/${REPO}/issues/${issue.number}`, {
    method: 'PATCH', body: JSON.stringify({ state: 'closed', state_reason: 'completed' })
  });
}

async function processIssue(issue) {
  if (issue.pull_request || !issue.title?.startsWith(PREFIX)) return;
  if (issue.user?.login?.toLowerCase() !== OWNER.toLowerCase()) {
    await completeIssue(issue, 'Rejected: issue author is not the configured repository owner.');
    return;
  }

  const prior = await gh(`/repos/${OWNER}/${REPO}/issues/${issue.number}/comments?per_page=100`);
  if (prior.some(comment => comment.body?.includes('VIVO-MCP-RESULT'))) {
    await gh(`/repos/${OWNER}/${REPO}/issues/${issue.number}`, {
      method: 'PATCH', body: JSON.stringify({ state: 'closed', state_reason: 'completed' })
    });
    return;
  }

  let request;
  try {
    if (typeof issue.body !== 'string' || issue.body.length > 16000) throw new Error('Issue body is missing or exceeds 16 KB');
    request = JSON.parse(issue.body);
    if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('Request must be a JSON object');
    if (typeof request.tool !== 'string' || !ALLOWED_TOOLS.has(request.tool)) throw new Error('Tool is not in the Vivo MCP non-Desktop-Commander allowlist');
    if (!available.has(request.tool)) throw new Error('Requested tool is not currently exposed by Vivo MCP');
    if (request.arguments !== undefined && (!request.arguments || typeof request.arguments !== 'object' || Array.isArray(request.arguments))) {
      throw new Error('arguments must be a JSON object');
    }
  } catch (error) {
    await completeIssue(issue, `Rejected request: ${error.message}`);
    return;
  }

  try {
    const result = await client.callTool({
      name: request.tool,
      arguments: request.arguments || {}
    });
    const payload = JSON.stringify(result, null, 2);
    await completeIssue(issue, `VIVO-MCP-RESULT\nVivo MCP result — tool: ${request.tool}\n\n\\`\\`\\`json\n${payload.slice(0, 45000)}\n\\`\\`\\``);
  } catch (error) {
    await completeIssue(issue, `VIVO-MCP-RESULT\nVivo MCP execution failed for ${request.tool}: ${String(error.message || error).slice(0, 3000)}`);
  }
}
let stopping = false;
process.on('SIGTERM', () => { stopping = true; });
process.on('SIGINT', () => { stopping = true; });

console.log(`Polling GitHub issues for ${OWNER}/${REPO} every ${POLL_MS} ms.`);
while (!stopping) {
  try {
    const issues = await gh(`/repos/${OWNER}/${REPO}/issues?state=open&per_page=100&sort=created&direction=asc`);
    for (const issue of issues) {
      if (stopping) break;
      if (!issue.pull_request && issue.title?.startsWith(PREFIX)) await processIssue(issue);
    }
  } catch (error) {
    console.error('Queue cycle failed:', String(error.message || error));
  }
  await delay(POLL_MS);
}

await client.close();
console.log('Vivo MCP GitHub queue stopped.');
