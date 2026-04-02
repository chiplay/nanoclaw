/**
 * OneCLI proxy agent for host-side Google API calls.
 *
 * Fetches the OneCLI container-config (proxy URL + CA certificate) and
 * creates a proxy agent that routes HTTPS traffic through the OneCLI
 * MITM gateway. The gateway injects real OAuth credentials into requests
 * so the host process only ever holds placeholder tokens.
 *
 * Uses a custom HttpsProxyAgent subclass to inject the OneCLI CA cert
 * into the TLS handshake for MITM'd connections (the base class doesn't
 * propagate constructor CA options to target TLS connections).
 */
import http from 'http';
import net from 'net';
import tls from 'tls';
import { HttpsProxyAgent } from 'https-proxy-agent';
import type { AgentConnectOpts } from 'agent-base';
import { ONECLI_URL } from './config.js';
import { logger } from './logger.js';

/**
 * Extends HttpsProxyAgent to inject a custom CA certificate into the
 * TLS options for the target connection (after the CONNECT tunnel).
 * The base class only passes `opts` from Node internals to tls.connect,
 * which doesn't include our custom CA.
 */
class OneCLIProxyAgent extends HttpsProxyAgent<string> {
  private caCerts: string[];

  constructor(proxyUrl: string, caCert: string) {
    super(proxyUrl);
    this.caCerts = [...tls.rootCertificates, caCert];
  }

  override async connect(
    req: http.ClientRequest,
    opts: AgentConnectOpts,
  ): Promise<net.Socket> {
    // Inject CA certs so tls.connect() trusts OneCLI's MITM certificates
    // alongside the default root CAs
    (opts as tls.ConnectionOptions).ca = this.caCerts;
    return super.connect(req, opts);
  }
}

let cached: OneCLIProxyAgent | null | undefined;
let cacheTime = 0;
const RETRY_INTERVAL_MS = 5 * 60 * 1000; // retry after 5 min on failure

export async function getOneCLIProxyAgent(): Promise<OneCLIProxyAgent | null> {
  if (cached !== undefined) {
    // Success is cached forever; failure retries after RETRY_INTERVAL_MS
    if (cached !== null || Date.now() - cacheTime < RETRY_INTERVAL_MS) {
      return cached;
    }
  }

  try {
    const res = await fetch(`${ONECLI_URL}/api/container-config`);
    if (!res.ok) {
      cached = null;
      return null;
    }
    const config = (await res.json()) as {
      env?: Record<string, string>;
      caCertificate?: string;
    };
    const proxyUrl = config.env?.HTTPS_PROXY;
    const caCert = config.caCertificate;
    if (!proxyUrl || !caCert) {
      cached = null;
      return null;
    }

    // Container config returns host.docker.internal; replace for host-side usage
    const hostProxyUrl = proxyUrl.replace('host.docker.internal', '127.0.0.1');

    cached = new OneCLIProxyAgent(hostProxyUrl, caCert);
    cacheTime = Date.now();

    logger.info('OneCLI proxy agent ready for host-side Google API calls');
    return cached;
  } catch {
    cached = null;
    cacheTime = Date.now();
    return null;
  }
}
