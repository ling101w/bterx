#!/usr/bin/env node
// Minimal zero-dependency loopback-to-UDS streaming HTTP forwarder for BTERX
// lightweight worker containers. Multiplexes http://127.0.0.1:<port>/<sockId>/*
// over Unix domain sockets in $BTERX_UDS_BRIDGE_DIR/<sockId>.sock so the host
// Go server never opens any TCP port to the container.

import http from "node:http";
import path from "node:path";

const bridgeDir = process.env.BTERX_UDS_BRIDGE_DIR || "/run/bterx-bridge";
const port = Number(process.env.BTERX_UDS_PROXY_PORT || "18789") || 18789;
const validSockRe = /^[a-zA-Z0-9_-]{1,80}$/;

const server = http.createServer((req, res) => {
  const rawUrl = req.url || "/";
  const match = rawUrl.match(/^\/([^/?]+)(\/.*|\?.*)?$/);
  if (!match || !validSockRe.test(match[1])) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("invalid bridge socket route\n");
    return;
  }
  const sockId = match[1];
  const upstreamPath = match[2] && match[2].startsWith("/") ? match[2] : "/" + (match[2] || "");
  const socketPath = path.join(bridgeDir, `${sockId}.sock`);

  const headers = { ...req.headers };
  delete headers.host;

  const proxyReq = http.request(
    {
      socketPath,
      path: upstreamPath,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    },
  );

  proxyReq.on("error", (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "application/json" });
    }
    res.end(JSON.stringify({ is_error: true, text: `uds bridge error: ${err.message}` }));
  });

  req.on("aborted", () => proxyReq.destroy());
  req.pipe(proxyReq);
});

server.listen(port, "127.0.0.1", () => {
  process.stderr.write(`[bterx-uds-forwarder] listening on 127.0.0.1:${port} -> ${bridgeDir}\n`);
});

const shutdown = () => server.close(() => process.exit(0));
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
