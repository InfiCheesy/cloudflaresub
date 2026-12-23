// Cloudflare Worker: KV short link subscription + access token protection
// Requires:
// - KV namespace binding: SUB_STORE
// - Secret/Variable: SUB_ACCESS_TOKEN
// Optional:
// - Secret/Variable: SUB_LINK_SECRET (legacy long-token compatibility)

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'content-type',
    },
  });
}

function text(body, status = 200, contentType = 'text/plain; charset=utf-8') {
  return new Response(body, {
    status,
    headers: {
      'content-type': contentType,
      'access-control-allow-origin': '*',
    },
  });
}

function b64EncodeUtf8(str) {
  return btoa(unescape(encodeURIComponent(str)));
}

function b64DecodeUtf8(str) {
  return decodeURIComponent(escape(atob(str)));
}

function escapeYaml(str = '') {
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, ' ');
}

function toBoolean(value) {
  const text = String(value || '').trim().toLowerCase();
  return text === '1' || text === 'true' || text === 'yes';
}

function formatHostForUrl(host) {
  const value = String(host || '').trim();
  if (value.includes(':') && !value.startsWith('[')) {
    return `[${value}]`;
  }
  return value;
}

function detectTarget(userAgent = '', explicitTarget = '') {
  const target = String(explicitTarget || '').trim().toLowerCase();
  if (target && target !== 'auto') {
    return target;
  }
  const ua = String(userAgent || '').toLowerCase();
  if (/clash|mihomo|stash|nekobox|meta/.test(ua)) {
    return 'clash';
  }
  if (/surge/.test(ua)) {
    return 'surge';
  }
  return 'raw';
}

function splitHostAndPort(input) {
  const value = String(input || '').trim();
  if (!value) return { server: '', port: undefined };

  if (value.startsWith('[')) {
    const match = value.match(/^\[([^\]]+)](?::(\d+))?$/);
    if (match) {
      return {
        server: match[1],
        port: match[2] ? Number(match[2]) : undefined,
      };
    }
  }

  const colonCount = (value.match(/:/g) || []).length;
  if (colonCount > 1) {
    return { server: value, port: undefined };
  }

  const match = value.match(/^(.*?)(?::(\d+))?$/);
  return {
    server: match?.[1] || value,
    port: match?.[2] ? Number(match[2]) : undefined,
  };
}

function parsePreferredEndpoints(input) {
  return String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const hashIndex = line.indexOf('#');
      const raw = hashIndex >= 0 ? line.slice(0, hashIndex) : line;
      const remark = hashIndex >= 0 ? line.slice(hashIndex + 1) : '';
      const { server, port } = splitHostAndPort(raw);
      return {
        server,
        port,
        remark: remark.trim(),
      };
    });
}

function parseVmess(link) {
  const raw = link.slice('vmess://'.length).trim();
  const obj = JSON.parse(b64DecodeUtf8(raw));
  const tlsVal = String(obj.tls || '').trim().toLowerCase();
  return {
    type: 'vmess',
    name: obj.ps || 'vmess',
    server: obj.add,
    originalServer: obj.add,
    port: Number(obj.port || 443),
    uuid: obj.id,
    aid: obj.aid ?? 0,
    cipher: obj.scy || 'auto',
    network: obj.net || 'ws',
    headerType: obj.type || 'none',
    tls: tlsVal === 'tls' || tlsVal === 'xtls' || tlsVal === 'reality',
    host: obj.host || '',
    path: obj.path || '/',
    sni: obj.sni || obj.host || '',
    alpn: obj.alpn || '',
    fp: obj.fp || '',
    allowInsecure: toBoolean(obj.allowInsecure),
  };
}

function parseUrlLike(link, type) {
  const u = new URL(link);
  const params = Object.fromEntries(u.searchParams.entries());
  const security = (u.searchParams.get('security') || (type === 'trojan' ? 'tls' : '')).toLowerCase();
  return {
    type,
    name: decodeURIComponent(u.hash.replace(/^#/, '')) || type,
    server: u.hostname,
    originalServer: u.hostname,
    port: Number(u.port || 443),
    password: type === 'trojan' ? decodeURIComponent(u.username) : undefined,
    uuid: type === 'vless' ? decodeURIComponent(u.username) : undefined,
    network: u.searchParams.get('type') || 'tcp',
    security,
    tls: security === 'tls' || security === 'reality',
    host: u.searchParams.get('host') || u.searchParams.get('sni') || '',
    path: u.searchParams.get('path') || '/',
    sni: u.searchParams.get('sni') || u.searchParams.get('host') || '',
    fp: u.searchParams.get('fp') || '',
    alpn: u.searchParams.get('alpn') || '',
    flow: u.searchParams.get('flow') || '',
    encryption: u.searchParams.get('encryption') || '',
    serviceName: u.searchParams.get('serviceName') || '',
    authority: u.searchParams.get('authority') || '',
    mode: u.searchParams.get('mode') || '',
    extra: u.searchParams.get('extra') || '',
    xPaddingBytes:
      u.searchParams.get('xPaddingBytes') ||
      u.searchParams.get('x-padding-bytes') ||
      u.searchParams.get('paddingBytes') ||
      u.searchParams.get('padding_bytes') ||
      '',
    pbk: u.searchParams.get('pbk') || '',
    sid: u.searchParams.get('sid') || '',
    spx: u.searchParams.get('spx') || '',
    allowInsecure: toBoolean(u.searchParams.get('allowInsecure') || u.searchParams.get('insecure')),
    params,
  };
}

function parseRawLinks(input) {
  const lines = String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const result = [];
  for (const line of lines) {
    if (line.startsWith('vmess://')) {
      result.push(parseVmess(line));
      continue;
    }
    if (line.startsWith('vless://')) {
      result.push(parseUrlLike(line, 'vless'));
      continue;
    }
    if (line.startsWith('trojan://')) {
      result.push(parseUrlLike(line, 'trojan'));
      continue;
    }
    try {
      const decoded = b64DecodeUtf8(line);
      if (/^(vmess|vless|trojan):\/\//m.test(decoded)) {
        result.push(...parseRawLinks(decoded));
      }
    } catch {}
  }
  return result;
}

function buildNodes(baseNodes, preferredEndpoints, options = {}) {
  const output = [];
  const prefix = (options.namePrefix || '').trim();
  let counter = 0;
  for (const node of baseNodes) {
    for (const ep of preferredEndpoints) {
      counter += 1;
      const nameParts = [];
      if (node.name) nameParts.push(node.name);
      if (prefix) nameParts.push(prefix);
      if (ep.remark) nameParts.push(ep.remark);
      else nameParts.push(String(counter));
      const keepOriginalHost = options.keepOriginalHost !== false;
      const fallbackHost = node.originalServer || '';
      output.push({
        ...node,
        name: nameParts.join(' | '),
        server: ep.server,
        port: ep.port || node.port,
        host: keepOriginalHost ? (node.host || node.sni || fallbackHost) : '',
        sni: keepOriginalHost ? (node.sni || node.host || fallbackHost) : '',
      });
    }
  }
  return output;
}

function encodeVmess(node) {
  const obj = {
    v: '2',
    ps: node.name,
    add: node.server,
    port: String(node.port),
    id: node.uuid,
    aid: String(node.aid ?? 0),
    scy: node.cipher || 'auto',
    net: node.network || 'ws',
    type: node.headerType || 'none',
    host: node.host || '',
    path: node.path || '/',
    tls: node.tls ? 'tls' : '',
    sni: node.sni || '',
    alpn: node.alpn || '',
    fp: node.fp || '',
  };
  if (node.allowInsecure) obj.allowInsecure = 1;
  return 'vmess://' + b64EncodeUtf8(JSON.stringify(obj));
}

function setOrDeleteParam(params, key, value) {
  if (value !== undefined && value !== null && String(value) !== '') {
    params.set(key, String(value));
  } else {
    params.delete(key);
  }
}

function encodeVless(node) {
  const url = new URL(`vless://${encodeURIComponent(node.uuid)}@${formatHostForUrl(node.server)}:${node.port}`);
  if (node.params) {
    for (const [k, v] of Object.entries(node.params)) {
      url.searchParams.set(k, v);
    }
  }
  url.searchParams.set('type', node.network || 'ws');
  if (node.encryption) url.searchParams.set('encryption', node.encryption);
  if (node.security) url.searchParams.set('security', node.security);
  else if (node.tls) url.searchParams.set('security', 'tls');
  setOrDeleteParam(url.searchParams, 'host', node.host);
  setOrDeleteParam(url.searchParams, 'sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  if (node.flow) url.searchParams.set('flow', node.flow);
  if (node.serviceName) url.searchParams.set('serviceName', node.serviceName);
  if (node.authority) url.searchParams.set('authority', node.authority);
  if (node.mode) url.searchParams.set('mode', node.mode);
  if (node.extra) url.searchParams.set('extra', node.extra);
  if (node.pbk) url.searchParams.set('pbk', node.pbk);
  if (node.sid) url.searchParams.set('sid', node.sid);
  if (node.spx) url.searchParams.set('spx', node.spx);
  if (node.allowInsecure) url.searchParams.set('allowInsecure', '1');
  url.hash = node.name;
  return url.toString();
}

function encodeTrojan(node) {
  const url = new URL(`trojan://${encodeURIComponent(node.password)}@${formatHostForUrl(node.server)}:${node.port}`);
  if (node.params) {
    for (const [k, v] of Object.entries(node.params)) {
      url.searchParams.set(k, v);
    }
  }
  if (node.network) url.searchParams.set('type', node.network);
  if (node.security) url.searchParams.set('security', node.security);
  else if (node.tls) url.searchParams.set('security', 'tls');
  setOrDeleteParam(url.searchParams, 'host', node.host);
  setOrDeleteParam(url.searchParams, 'sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  if (node.serviceName) url.searchParams.set('serviceName', node.serviceName);
  if (node.authority) url.searchParams.set('authority', node.authority);
  if (node.pbk) url.searchParams.set('pbk', node.pbk);
  if (node.sid) url.searchParams.set('sid', node.sid);
  if (node.spx) url.searchParams.set('spx', node.spx);
  if (node.allowInsecure) url.searchParams.set('allowInsecure', '1');
  url.hash = node.name;
  return url.toString();
}

function renderRaw(nodes) {
  const lines = nodes
    .map((node) => {
      if (node.type === 'vmess') return encodeVmess(node);
      if (node.type === 'vless') return encodeVless(node);
      if (node.type === 'trojan') return encodeTrojan(node);
      return '';
    })
    .filter(Boolean);
  return b64EncodeUtf8(lines.join('\n'));
}

function normalizeClashNetwork(network = 'tcp') {
  const lower = String(network || 'tcp').trim().toLowerCase();
  if (lower === 'splithttp') return 'xhttp';
  if (lower === 'raw') return 'tcp';
  return lower || 'tcp';
}

function parseExtraJson(extra) {
  if (!extra) return null;
  if (typeof extra === 'object') return extra;
  try {
    const parsed = JSON.parse(String(extra));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function camelToKebab(str) {
  return String(str).replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
}

function appendClashTransportOpts(lines, node, network, hostValue) {
  if (network === 'ws') {
    lines.push(
      `    ws-opts:`,
      `      path: "${escapeYaml(node.path || '/')}"`,
      `      headers:`,
      `        Host: "${escapeYaml(hostValue)}"`
    );
    return;
  }

  if (network === 'xhttp') {
    lines.push(`    xhttp-opts:`);
    lines.push(`      path: "${escapeYaml(node.path || '/')}"`);
    if (hostValue) {
      lines.push(`      host: "${escapeYaml(hostValue)}"`);
    }
    if (node.mode) {
      lines.push(`      mode: "${escapeYaml(node.mode)}"`);
    }

    const extraObj = parseExtraJson(node.extra);
    if (extraObj) {
      if (extraObj.headers && typeof extraObj.headers === 'object') {
        const entries = Object.entries(extraObj.headers);
        if (entries.length) {
          lines.push(`      headers:`);
          for (const [k, v] of entries) {
            lines.push(`        ${k}: "${escapeYaml(String(v))}"`);
          }
        }
      }
      if (typeof extraObj.noGRPCHeader === 'boolean') {
        lines.push(`      no-grpc-header: ${extraObj.noGRPCHeader}`);
      }
      if (typeof extraObj.noSSEHeader === 'boolean') {
        lines.push(`      no-sse-header: ${extraObj.noSSEHeader}`);
      }
      const paddingBytes =
        extraObj.xPaddingBytes ??
        extraObj['x-padding-bytes'] ??
        extraObj.paddingBytes ??
        extraObj.padding_bytes ??
        node.xPaddingBytes;
      if (paddingBytes !== undefined && paddingBytes !== '') {
        lines.push(`      x-padding-bytes: "${escapeYaml(String(paddingBytes))}"`);
      }
      if (extraObj.scMaxEachPostBytes !== undefined && extraObj.scMaxEachPostBytes !== '') {
        const val = typeof extraObj.scMaxEachPostBytes === 'number'
          ? extraObj.scMaxEachPostBytes
          : `"${escapeYaml(String(extraObj.scMaxEachPostBytes))}"`;
        lines.push(`      sc-max-each-post-bytes: ${val}`);
      }
      if (extraObj.scMinPostsIntervalMs !== undefined && extraObj.scMinPostsIntervalMs !== '') {
        const val = typeof extraObj.scMinPostsIntervalMs === 'number'
          ? extraObj.scMinPostsIntervalMs
          : `"${escapeYaml(String(extraObj.scMinPostsIntervalMs))}"`;
        lines.push(`      sc-min-posts-interval-ms: ${val}`);
      }
      if (extraObj.xmux && typeof extraObj.xmux === 'object') {
        const entries = Object.entries(extraObj.xmux);
        if (entries.length) {
          lines.push(`      reuse-settings:`);
          for (const [k, v] of entries) {
            const key = camelToKebab(k);
            const val = typeof v === 'number' || typeof v === 'boolean' ? v : `"${escapeYaml(String(v))}"`;
            lines.push(`        ${key}: ${val}`);
          }
        }
      }
    } else if (node.xPaddingBytes !== undefined && node.xPaddingBytes !== '') {
      lines.push(`      x-padding-bytes: "${escapeYaml(String(node.xPaddingBytes))}"`);
    }
    return;
  }

  if (network === 'grpc') {
    lines.push(`    grpc-opts:`);
    lines.push(`      grpc-service-name: "${escapeYaml(node.serviceName || '')}"`);
    return;
  }

  if (network === 'http' || network === 'h2') {
    lines.push(`    http-opts:`);
    lines.push(`      path: ["${escapeYaml(node.path || '/')}"]`);
    if (hostValue) {
      lines.push(`      headers:`);
      lines.push(`        Host: ["${escapeYaml(hostValue)}"]`);
    }
  }
}

function appendClashTlsExtras(lines, node) {
  if (node.tls && node.allowInsecure) {
    lines.push(`    skip-cert-verify: true`);
  }
  if (node.alpn) {
    const alpnList = String(node.alpn)
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
      .map((item) => `"${escapeYaml(item)}"`);
    if (alpnList.length) {
      lines.push(`    alpn: [${alpnList.join(', ')}]`);
    }
  }
  if (node.fp) {
    lines.push(`    client-fingerprint: "${escapeYaml(node.fp)}"`);
  }
  if (node.security === 'reality' && node.pbk) {
    lines.push(`    reality-opts:`);
    lines.push(`      public-key: "${escapeYaml(node.pbk)}"`);
    if (node.sid) {
      lines.push(`      short-id: "${escapeYaml(node.sid)}"`);
    }
  }
}

function renderClash(nodes) {
  const proxies = nodes
    .map((node) => {
      if (node.type === 'vmess') {
        const network = normalizeClashNetwork(node.network || 'ws');
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vmess`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    alterId: 0`,
          `    cipher: ${node.cipher || 'auto'}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${network}`,
        ];

        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }
        appendClashTlsExtras(lines, node);
        appendClashTransportOpts(lines, node, network, node.host || node.sni || '');

        return lines.join('\n');
      }

      if (node.type === 'vless') {
        const network = normalizeClashNetwork(node.network || 'ws');
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vless`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${network}`,
        ];

        if (node.flow) {
          lines.push(`    flow: "${escapeYaml(node.flow)}"`);
        }
        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }
        appendClashTlsExtras(lines, node);
        appendClashTransportOpts(lines, node, network, node.host || node.sni || '');

        return lines.join('\n');
      }

      if (node.type === 'trojan') {
        const network = normalizeClashNetwork(node.network || 'tcp');
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: trojan`,
          `    server: ${node.server}`,
          `    port: ${node.port}`,
          `    password: "${escapeYaml(node.password || '')}"`,
          `    udp: true`,
        ];

        if (node.sni) {
          lines.push(`    sni: "${escapeYaml(node.sni)}"`);
        }

        if (node.tls !== false) {
          lines.push(`    tls: true`);
        }
        appendClashTlsExtras(lines, node);

        if (node.network) {
          lines.push(`    network: ${network}`);
        }
        appendClashTransportOpts(lines, node, network, node.host || node.sni || '');

        return lines.join('\n');
      }

      return '';
    })
    .filter(Boolean);

  const proxyNames = nodes.map(
    (node) => `      - "${escapeYaml(node.name)}"`
  );

  const allGroupMembers = [
    `      - "自动选择"`,
    ...proxyNames,
    `      - DIRECT`,
  ];

  const autoGroupMembers = proxyNames.length ? proxyNames : [`      - DIRECT`];

  return [
    `mixed-port: 7890`,
    `allow-lan: false`,
    `mode: rule`,
    `log-level: info`,
    `ipv6: true`,
    ``,
    `proxies:`,
    ...(proxies.length ? proxies : []),
    ``,
    `proxy-groups:`,
    `  - name: "自动选择"`,
    `    type: url-test`,
    `    url: "http://www.gstatic.com/generate_204"`,
    `    interval: 300`,
    `    tolerance: 50`,
    `    proxies:`,
    ...autoGroupMembers,
    ``,
    `  - name: "节点选择"`,
    `    type: select`,
    `    proxies:`,
    ...allGroupMembers,
    ``,
    `rules:`,
    `  - MATCH,节点选择`,
  ].join('\n');
}

function renderSurge(nodes, baseUrl, accessToken) {
  const supported = nodes.filter((node) => node.type === 'vmess' || node.type === 'trojan');
  const proxies = supported.map((node) => {
    const skipVerify = node.allowInsecure ? 'true' : 'false';
    if (node.type === 'vmess') {
      const params = [
        `username=${node.uuid}`,
        `vmess-aead=true`,
        `tls=${node.tls ? 'true' : 'false'}`,
        `skip-cert-verify=${skipVerify}`,
      ];
      if (node.sni) params.push(`sni=${node.sni}`);
      if (node.network === 'ws') {
        params.push('ws=true');
        params.push(`ws-path=${node.path || '/'}`);
        if (node.host) params.push(`ws-headers=Host:"${node.host}"`);
      }
      return `${node.name} = vmess, ${formatHostForUrl(node.server)}, ${node.port}, ${params.join(', ')}`;
    }
    const params = [
      `password=${node.password || ''}`,
      `skip-cert-verify=${skipVerify}`,
    ];
    if (node.sni) params.push(`sni=${node.sni}`);
    if (node.network === 'ws') {
      params.push('ws=true');
      params.push(`ws-path=${node.path || '/'}`);
      if (node.host) params.push(`ws-headers=Host:"${node.host}"`);
    }
    return `${node.name} = trojan, ${formatHostForUrl(node.server)}, ${node.port}, ${params.join(', ')}`;
  });

  const groupMembers = supported.length ? supported.map((n) => n.name).join(', ') : 'DIRECT';

  return [
    '[General]',
    'skip-proxy = 127.0.0.1, localhost',
    '',
    '[Proxy]',
    ...proxies,
    '',
    '[Proxy Group]',
    `Proxy = select, ${groupMembers}`,
    '',
    '[Rule]',
    'FINAL,Proxy',
    '',
    '; token-protected subscription',
    `; ${baseUrl}?token=${accessToken}`,
  ].join('\n');
}

function createShortId(length = 10) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = '';
  for (let i = 0; i < length; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

async function createUniqueShortId(env, tries = 8) {
  for (let i = 0; i < tries; i++) {
    const id = createShortId(10);
    const exists = await env.SUB_STORE.get(`sub:${id}`);
    if (!exists) return id;
  }
  throw new Error('无法生成唯一短链接，请稍后再试');
}

function normalizeLines(value = '') {
  return String(value)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .sort()
    .join('\n');
}

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function buildDedupHash(body) {
  const normalized = {
    nodeLinks: normalizeLines(body.nodeLinks || ''),
    preferredIps: normalizeLines(body.preferredIps || ''),
    namePrefix: String(body.namePrefix || '').trim(),
    keepOriginalHost: body.keepOriginalHost !== false,
  };
  return sha256Hex(JSON.stringify(normalized));
}

async function handleGenerate(request, env, url) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: '请求体不是合法 JSON' }, 400);
  }

  const baseNodes = parseRawLinks(body.nodeLinks || '');
  const preferredEndpoints = parsePreferredEndpoints(body.preferredIps || '');

  if (!baseNodes.length) return json({ ok: false, error: '没有识别到可用节点' }, 400);
  if (!preferredEndpoints.length) return json({ ok: false, error: '没有识别到可用优选地址' }, 400);

  const options = {
    namePrefix: body.namePrefix || '',
    keepOriginalHost: body.keepOriginalHost !== false,
  };

  const nodes = buildNodes(baseNodes, preferredEndpoints, options);

  const payload = {
    version: 1,
    createdAt: new Date().toISOString(),
    options,
    nodes,
  };

  const dedupHash = await buildDedupHash(body);
  const dedupKey = `dedup:${dedupHash}`;

  let id = await env.SUB_STORE.get(dedupKey);

  if (!id) {
    id = await createUniqueShortId(env);
    const ttl = 60 * 60 * 24 * 7; // 7天

    await env.SUB_STORE.put(`sub:${id}`, JSON.stringify(payload), {
      expirationTtl: ttl,
    });

    await env.SUB_STORE.put(dedupKey, id, {
      expirationTtl: ttl,
    });
  }

  const origin = url.origin;
  const accessToken = env.SUB_ACCESS_TOKEN || '';
  const withToken = (target) =>
    `${origin}/sub/${id}${
      target
        ? `?target=${target}&token=${encodeURIComponent(accessToken)}`
        : `?token=${encodeURIComponent(accessToken)}`
    }`;

  return json({
    ok: true,
    storage: 'kv',
    deduplicated: true,
    shortId: id,
    urls: {
      auto: withToken(''),
      raw: withToken('raw'),
      clash: withToken('clash'),
      surge: withToken('surge'),
    },
    counts: {
      inputNodes: baseNodes.length,
      preferredEndpoints: preferredEndpoints.length,
      outputNodes: nodes.length,
    },
    preview: nodes.slice(0, 20).map((node) => ({
      name: node.name,
      type: node.type,
      server: node.server,
      port: node.port,
      host: node.host || '',
      sni: node.sni || '',
    })),
    warnings: accessToken ? [] : ['未检测到 SUB_ACCESS_TOKEN，订阅链接将没有第二层访问保护。'],
  });
}

function validateAccessToken(url, env) {
  const expected = env.SUB_ACCESS_TOKEN;
  if (!expected) return { ok: true };
  const provided = url.searchParams.get('token') || '';
  if (!provided || provided !== expected) {
    return { ok: false, response: text('Forbidden: invalid token', 403) };
  }
  return { ok: true };
}

async function handleSub(request, url, env) {
  const tokenCheck = validateAccessToken(url, env);
  if (!tokenCheck.ok) return tokenCheck.response;

  const id = url.pathname.split('/').pop();
  if (!id) return text('missing id', 400);

  const raw = await env.SUB_STORE.get(`sub:${id}`);
  if (!raw) return text('not found', 404);

  const record = JSON.parse(raw);
  const nodes = record.nodes || [];
  const target = detectTarget(request.headers.get('user-agent') || '', url.searchParams.get('target') || '');

  if (target === 'clash') {
    return text(renderClash(nodes), 200, 'text/yaml; charset=utf-8');
  }
  if (target === 'surge') {
    return text(
      renderSurge(nodes, url.origin + url.pathname, env.SUB_ACCESS_TOKEN || ''),
      200,
      'text/plain; charset=utf-8',
    );
  }
  return text(renderRaw(nodes), 200, 'text/plain; charset=utf-8');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,OPTIONS',
          'access-control-allow-headers': 'content-type',
        },
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/generate') {
      return handleGenerate(request, env, url);
    }

    if (request.method === 'GET' && url.pathname.startsWith('/sub/')) {
      return handleSub(request, url, env);
    }

    return env.ASSETS.fetch(request);
  },
};