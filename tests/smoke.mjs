import assert from 'node:assert/strict';
import {
  decryptPayload,
  encryptPayload,
  expandNodes,
  parseNodeLinks,
  parsePreferredEndpoints,
  renderClashSubscription,
  renderRawSubscription,
  renderSurgeSubscription,
} from '../src/core.js';
import worker from '../src/worker.js';

const vmess = 'vmess://ewogICJ2IjogIjIiLAogICJwcyI6ICJkZW1vLXdzLXRscyIsCiAgImFkZCI6ICJlZGdlLmV4YW1wbGUuY29tIiwKICAicG9ydCI6ICI0NDMiLAogICJpZCI6ICIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLAogICJzY3kiOiAiYXV0byIsCiAgIm5ldCI6ICJ3cyIsCiAgInRscyI6ICJ0bHMiLAogICJwYXRoIjogIi93cyIsCiAgImhvc3QiOiAiZWRnZS5leGFtcGxlLmNvbSIsCiAgInNuaSI6ICJlZGdlLmV4YW1wbGUuY29tIiwKICAiZnAiOiAiY2hyb21lIiwKICAiYWxwbiI6ICJoMixodHRwLzEuMSIKfQ==';

const { nodes } = parseNodeLinks(vmess);
assert.equal(nodes.length, 1);
assert.equal(nodes[0].type, 'vmess');
assert.equal(nodes[0].server, 'edge.example.com');

const { endpoints } = parsePreferredEndpoints('104.16.1.2#HK\n104.17.2.3:2053#US');
assert.equal(endpoints.length, 2);

const expanded = expandNodes(nodes, endpoints, { keepOriginalHost: true, namePrefix: 'CF' });
assert.equal(expanded.nodes.length, 2);
assert.equal(expanded.nodes[0].server, '104.16.1.2');
assert.equal(expanded.nodes[0].hostHeader, 'edge.example.com');
assert.equal(expanded.nodes[1].port, 2053);

const raw = renderRawSubscription(expanded.nodes);
assert.ok(raw.length > 10);

const clash = renderClashSubscription(expanded.nodes);
assert.match(clash, /proxies:/);
assert.match(clash, /edge\.example\.com/);

const surge = renderSurgeSubscription(expanded.nodes, 'https://sub.example.com/sub/demo?target=surge');
assert.match(surge, /\[Proxy]/);
assert.match(surge, /vmess/);

const secret = 'this-is-a-very-secret-key';
const token = await encryptPayload({ nodes: expanded.nodes }, secret);
const payload = await decryptPayload(token, secret);
assert.equal(payload.nodes.length, 2);

// XHTTP + Reality test (core.js)
const xhttpExtra = encodeURIComponent(
  JSON.stringify({
    noGRPCHeader: true,
    scMaxEachPostBytes: 1000000,
    xPaddingObfsMode: true,
    xPaddingKey: 'x_padding',
    xPaddingHeader: 'Referer',
    xPaddingPlacement: 'queryInHeader',
    xPaddingMethod: 'tokenish',
    xmux: { maxConcurrency: '16-32', hKeepAlivePeriod: 30 },
    downloadSettings: {
      path: '/download',
      host: 'download.example.com',
      maxReceiveBufferPerStream: 8388608,
      xPaddingObfsMode: true,
      xPaddingKey: 'x_padding',
      xPaddingHeader: 'Referer',
      xPaddingPlacement: 'queryInHeader',
      xPaddingMethod: 'tokenish',
      headers: { 'X-Download': 'yes' },
      nameCertVerify: 'download.example.com',
      clientFingerprint: 'chrome',
      echOpts: { enable: true, queryServerName: 'cloudflare-ech.com' },
      xmux: { maxConcurrency: '8-16', hKeepAlivePeriod: 0 },
    },
  }),
);
const vlessXhttp = `vless://00000000-0000-4000-8000-000000000002@origin.example.com:443?type=xhttp&security=reality&sni=cdn.example.com&host=cdn.example.com&path=%2Fxhttp-path&mode=packet-up&fp=chrome&alpn=h2,http%2F1.1&pbk=test-pbk&sid=abcd&extra=${xhttpExtra}#xhttp-node`;
const parsedXhttp = parseNodeLinks(vlessXhttp);
assert.equal(parsedXhttp.nodes.length, 1);
const expandedXhttp = expandNodes(parsedXhttp.nodes, endpoints, { keepOriginalHost: true });
const clashXhttp = renderClashSubscription(expandedXhttp.nodes);
assert.match(clashXhttp, /network: xhttp/);
assert.match(clashXhttp, /xhttp-opts:/);
assert.match(clashXhttp, /path: "\/xhttp-path"/);
assert.match(clashXhttp, /host: "cdn\.example\.com"/);
assert.match(clashXhttp, /mode: "packet-up"/);
assert.match(clashXhttp, /no-grpc-header: true/);
assert.match(clashXhttp, /sc-max-each-post-bytes: 1000000/);
assert.match(clashXhttp, /reuse-settings:/);
assert.match(clashXhttp, /x-padding-obfs-mode: true/);
assert.match(clashXhttp, /x-padding-key: "x_padding"/);
assert.match(clashXhttp, /x-padding-header: "Referer"/);
assert.match(clashXhttp, /x-padding-placement: "queryInHeader"/);
assert.match(clashXhttp, /x-padding-method: "tokenish"/);
assert.match(clashXhttp, /download-settings:/);
assert.match(clashXhttp, /path: "\/download"/);
assert.match(clashXhttp, /max-concurrency: "8-16"/);
assert.match(clashXhttp, /max-receive-buffer-per-stream: 8388608/);
assert.match(clashXhttp, /download-settings:[\s\S]*x-padding-obfs-mode: true/);
assert.match(clashXhttp, /download-settings:[\s\S]*x-padding-method: "tokenish"/);
assert.match(clashXhttp, /fingerprint: "chrome"/);
assert.match(clashXhttp, /"X-Download": "yes"/);
assert.match(clashXhttp, /name-cert-verify: "download.example.com"/);
assert.match(clashXhttp, /client-fingerprint: "chrome"/);
assert.match(clashXhttp, /ech-opts:/);
assert.match(clashXhttp, /query-server-name: "cloudflare-ech.com"/);
assert.match(clashXhttp, /max-concurrency: "16-32"/);
assert.match(clashXhttp, /h-keep-alive-period: 30/);
assert.match(clashXhttp, /reality-opts:/);
assert.match(clashXhttp, /public-key: "test-pbk"/);
assert.match(clashXhttp, /short-id: "abcd"/);

// XHTTP test (worker.js)
const kvMap = new Map();
const mockEnv = {
  SUB_ACCESS_TOKEN: 'test-token-123456',
  SUB_STORE: {
    async get(key) {
      return kvMap.get(key) ?? null;
    },
    async put(key, value) {
      kvMap.set(key, value);
    },
  },
  ASSETS: {
    async fetch() {
      return new Response('ok');
    },
  },
};

const genRes = await worker.fetch(
  new Request('https://sub.example.com/api/generate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      nodeLinks: vlessXhttp,
      preferredIps: '104.16.1.2#HK',
      keepOriginalHost: true,
    }),
  }),
  mockEnv,
);
assert.equal(genRes.status, 200);
const genJson = await genRes.json();
assert.equal(genJson.ok, true);

const clashRes = await worker.fetch(
  new Request(`${genJson.urls.clash}`),
  mockEnv,
);
assert.equal(clashRes.status, 200);
const workerClashYaml = await clashRes.text();
assert.match(workerClashYaml, /network: xhttp/);
assert.match(workerClashYaml, /xhttp-opts:/);
assert.match(workerClashYaml, /path: "\/xhttp-path"/);
assert.match(workerClashYaml, /host: "cdn\.example\.com"/);
assert.match(workerClashYaml, /mode: "packet-up"/);
assert.match(workerClashYaml, /no-grpc-header: true/);
assert.match(workerClashYaml, /reuse-settings:/);
assert.match(workerClashYaml, /x-padding-obfs-mode: true/);
assert.match(workerClashYaml, /x-padding-key: "x_padding"/);
assert.match(workerClashYaml, /x-padding-header: "Referer"/);
assert.match(workerClashYaml, /x-padding-placement: "queryInHeader"/);
assert.match(workerClashYaml, /x-padding-method: "tokenish"/);
assert.match(workerClashYaml, /download-settings:/);
assert.match(workerClashYaml, /path: "\/download"/);
assert.match(workerClashYaml, /max-concurrency: "8-16"/);
assert.match(workerClashYaml, /max-receive-buffer-per-stream: 8388608/);
assert.match(workerClashYaml, /download-settings:[\s\S]*x-padding-obfs-mode: true/);
assert.match(workerClashYaml, /download-settings:[\s\S]*x-padding-method: "tokenish"/);
assert.match(workerClashYaml, /fingerprint: "chrome"/);
assert.match(workerClashYaml, /"X-Download": "yes"/);
assert.match(workerClashYaml, /name-cert-verify: "download.example.com"/);
assert.match(workerClashYaml, /client-fingerprint: "chrome"/);
assert.match(workerClashYaml, /ech-opts:/);
assert.match(workerClashYaml, /query-server-name: "cloudflare-ech.com"/);
assert.match(workerClashYaml, /client-fingerprint: "chrome"/);
assert.match(workerClashYaml, /alpn: \["h2", "http\/1\.1"\]/);
assert.match(workerClashYaml, /reality-opts:/);
assert.match(workerClashYaml, /public-key: "test-pbk"/);

// padding_bytes + fallback SNI + IPv6 + UA auto-detect + allowInsecure + raw->tcp
const xhttpPaddingExtra = encodeURIComponent(JSON.stringify({ padding_bytes: '100-1000' }));
const vlessNoSni = `vless://00000000-0000-4000-8000-000000000003@origin.example.com:443?type=xhttp&security=tls&allowInsecure=1&extra=${xhttpPaddingExtra}#no-sni`;
const vlessRawTcp = `vless://00000000-0000-4000-8000-000000000004@origin2.example.com:443?type=raw&security=tls#raw-tcp`;
const genRes2 = await worker.fetch(
  new Request('https://sub.example.com/api/generate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      nodeLinks: `${vlessNoSni}\n${vlessRawTcp}`,
      preferredIps: '[2606:4700::1]:2053#V6\n2606:4700::2#V6Bare',
      keepOriginalHost: true,
    }),
  }),
  mockEnv,
);
assert.equal(genRes2.status, 200);
const genJson2 = await genRes2.json();

// Auto link with Mihomo UA should return Clash YAML
const autoClashRes = await worker.fetch(
  new Request(genJson2.urls.auto, { headers: { 'user-agent': 'clash-verge/v2.0.0 mihomo' } }),
  mockEnv,
);
assert.equal(autoClashRes.status, 200);
const autoClashYaml = await autoClashRes.text();
assert.match(autoClashYaml, /x-padding-bytes: "100-1000"/);
assert.match(autoClashYaml, /servername: "origin\.example\.com"/);
assert.match(autoClashYaml, /skip-cert-verify: true/);
assert.match(autoClashYaml, /network: tcp/);

// Raw link with IPv6 endpoints should encode valid bracketed URLs
const rawRes2 = await worker.fetch(new Request(genJson2.urls.raw), mockEnv);
assert.equal(rawRes2.status, 200);
const rawDecoded2 = Buffer.from(await rawRes2.text(), 'base64').toString('utf8');
assert.match(rawDecoded2, /@\[2606:4700::1\]:2053/);
assert.match(rawDecoded2, /@\[2606:4700::2\]:443/);
assert.match(rawDecoded2, /sni=origin\.example\.com/);

console.log('smoke test passed');
