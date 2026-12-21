# GitHub command queue bridge

This is a quota-saving transport for ChatGPT Free. ChatGPT uses the already-connected GitHub integration to create a request issue; a small agent on VivoPC polls that issue and calls the local Vivo MCP server directly. Desktop Commander is not used for individual operations.

## Security model

- The agent calls only the local `http://127.0.0.1:8765/mcp` endpoint with the existing Vivo MCP bearer token.
- GitHub is used only as a request/result queue.
- Requests are accepted only from the configured repository owner.
- Tool names are restricted to the explicit non-Desktop-Commander allowlist in `src/github-queue-agent.js`.
- Terminal/process/file tools exposed by the embedded Desktop Commander layer are intentionally excluded.
- Use a fine-grained GitHub token restricted to this repository with Issues: Read and write. Do not use a classic token or a token with organization-wide permissions.

## One-time VivoPC setup

1. Confirm the repository has been deployed to `/opt/vivo-mcp` and the Vivo MCP service is active.
2. Copy `src/github-queue-agent.js` to `/opt/vivo-mcp/src/github-queue-agent.js`.
3. Create `/etc/vivo-mcp/github-queue.env` with mode 0600:

   ```ini
   GH_OWNER=Stefan1578
   GH_REPO=vivo-mcp
   GH_TOKEN=PASTE_FINE_GRAINED_REPOSITORY_TOKEN
   VIVO_MCP_URL=http://127.0.0.1:8765/mcp
   MCP_TOKEN_FILE=/etc/vivo-mcp/bearer.token
   POLL_MS=5000
   ```

4. Install `deploy/vivo-mcp-github-queue.service` as `/etc/systemd/system/vivo-mcp-github-queue.service`.
5. Run:

   ```sh
   systemctl daemon-reload
   systemctl enable --now vivo-mcp-github-queue.service
   systemctl status vivo-mcp-github-queue.service
   ```

The agent uses the MCP SDK already installed with Vivo MCP; it does not require a second MCP server or Desktop Commander calls.

## Submit a request

Create an issue in this repository with a title beginning `[VIVO-MCP]` and a body containing only JSON:

```json
{
  "tool": "network_inventory",
  "arguments": {}
}
```

The agent adds the result as an issue comment and closes the issue. The ChatGPT GitHub connector can then read the result. Do not put secrets in issue bodies or comments.

## Important

This branch contains the bridge implementation but cannot activate it on VivoPC by itself. The one-time service installation and a repository-scoped GitHub token must be configured on the VivoPC. Once installed, normal requests/results do not consume Desktop Commander operation quotas.
