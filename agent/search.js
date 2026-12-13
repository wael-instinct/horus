'use strict';
// The search transport behind the web.search tool. One shape, four providers:
//
//   duckduckgo - the live web, no key. Fetches DuckDuckGo's HTML endpoint and reads the result
//                blocks out of it. This is the CLI default, because a search that never leaves
//                the machine is not a search.
//   brave      - the live web, with your own Brave Search API key (HORUS_SEARCH_KEY). Cleaner and
//                more stable than scraping, and it costs nothing to leave unset.
//   http       - a search endpoint you host yourself, HORUS_SEARCH_URL, answering
//                {"results":[{"title","url","snippet"}]}. Kept for anyone who wants their own.
//   offline    - agent/corpus.json, a bundled sample index. No network at all. This is the
//                library default so tests and the demo run deterministically, and the CLI says
//                which one it is using on its first line.
//
// A failure throws: the gateway turns that into a tool error, the task stops. A search that
// silently returns nothing would look like an empty world, not a broken pipe - so "the page had
// no parseable results" is an error, and only a page that says it found nothing returns [].
const corpus = require('./corpus.json');
const { decodeEntities, stripTags } = require('./text');

const TASHKEEL = /[\u0610-\u061A\u064B-\u0652\u0670\u06D6-\u06ED\u0640]/g;
const PROVIDERS = ['offline', 'duckduckgo', 'brave', 'http'];

const DDG_URL = 'https://html.duckduckgo.com/html/';
const BRAVE_URL = 'https://api.search.brave.com/res/v1/web/search';
const BROWSER_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36';

function normalize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(TASHKEEL, '')
    .replace(/[أإآ]/g, 'ا')
    .replace(/ى/g, 'ي')
    .replace(/ة/g, 'ه');
}

const STOP = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'about', 'out', 'are', 'was',
  'search', 'write', 'report', 'send', 'email', 'mail', 'please', 'then', 'give', 'make',
  'في', 'من', 'على', 'عن', 'مع', 'الى', 'إلى', 'اللي', 'التي', 'ده', 'دي', 'او', 'أو', 'و',
  'ثم', 'ابحث', 'اكتب', 'ابعت', 'أرسل', 'ارسل', 'تقرير', 'ملخص', 'بريد', 'ايميل', 'إيميل',
  'لي', 'ليه', 'علي', 'عليه', 'كمان', 'برضو', 'عشان', 'علشان'
]);

function tokens(text) {
  const words = normalize(text).match(/[\p{L}\p{N}]+/gu) || [];
  return words.filter((w) => w.length > 2 && !STOP.has(w));
}

function scoreDoc(doc, queryTokens) {
  const haystack = tokens([doc.title, doc.snippet, (doc.tags || []).join(' ')].join(' '));
  const set = new Set(haystack);
  const titleSet = new Set(tokens(doc.title));
  let score = 0;
  for (const token of queryTokens) {
    if (titleSet.has(token)) score += 3;
    else if (set.has(token)) score += 1;
  }
  return score;
}

function offlineSearch(query, opts) {
  const options = opts || {};
  const limit = options.limit || 3;
  const queryTokens = tokens(query);
  if (queryTokens.length === 0) return [];
  const scored = corpus.docs
    .map((doc) => ({ doc, score: scoreDoc(doc, queryTokens) }))
    .filter((row) => row.score > 0)
    .sort((a, b) => (b.score - a.score) || String(a.doc.id).localeCompare(String(b.doc.id)))
    .slice(0, limit);
  return scored.map((row) => ({
    title: row.doc.title,
    url: row.doc.url,
    snippet: row.doc.snippet,
    lang: row.doc.lang
  }));
}

// ---- DuckDuckGo ------------------------------------------------------------

// Result links come back wrapped: //duckduckgo.com/l/?uddg=<encoded target>&rut=... Unwrap it so
// the URL we hand on is the page, not a redirect through the search engine.
function unwrapDuckDuckGoLink(href) {
  let url = String(href || '').trim();
  if (url.startsWith('//')) url = 'https:' + url;
  if (/^https?:\/\/([a-z0-9-]+\.)*duckduckgo\.com\/l\//i.test(url)) {
    const query = url.split('?')[1] || '';
    let target = null;
    try {
      target = new URLSearchParams(query).get('uddg');
    } catch (err) {
      target = null;
    }
    if (target) {
      try { return decodeURIComponent(target); } catch (err) { return target; }
    }
  }
  return url;
}

function isUsableResultUrl(url) {
  if (!/^https?:\/\//i.test(url)) return false;
  try {
    const parsed = new URL(url);
    // DuckDuckGo's own ad clicks land on duckduckgo.com/y.js. They are not results.
    if (/(^|\.)duckduckgo\.com$/i.test(parsed.hostname) && parsed.pathname.startsWith('/y.js')) return false;
    return Boolean(parsed.hostname);
  } catch (err) {
    return false;
  }
}

// Read the result blocks out of a DuckDuckGo HTML page. Exported so a test can run it over a
// saved page instead of the network: the parser is the part that can be wrong.
function parseDuckDuckGo(html, opts) {
  const options = opts || {};
  const limit = options.limit || 5;
  const text = String(html === undefined || html === null ? '' : html);
  const found = [];
  const seen = new Set();
  const anchor = /<a[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g;
  let match = anchor.exec(text);
  while (match !== null && found.length < limit) {
    const url = unwrapDuckDuckGoLink(decodeEntities(match[1]));
    const title = stripTags(match[2]);
    if (isUsableResultUrl(url) && title && !seen.has(url)) {
      seen.add(url);
      const rest = text.slice(anchor.lastIndex);
      const snippetMatch = rest.match(/class="[^"]*\bresult__snippet\b[^"]*"[^>]*>([\s\S]*?)<\/a>/);
      found.push({
        title,
        url,
        snippet: snippetMatch ? stripTags(snippetMatch[1]) : ''
      });
    }
    match = anchor.exec(text);
  }
  return found;
}

function saysNoResults(html) {
  return /class="[^"]*\bno-results\b/i.test(String(html || ''));
}

// ---- the client ------------------------------------------------------------

// Which provider each caller gets when nobody says. Two answers, on purpose:
//   libraryProvider - the bundled sample index. A library call must not need the network to be
//                     correct or repeatable, so an embedding and a test get deterministic results.
//   cliProvider     - the live web. A person typing a command expects a real search, and the CLI
//                     prints which provider it used before anything runs.
function libraryProvider(env) {
  const e = env || {};
  if (e.HORUS_SEARCH_PROVIDER && PROVIDERS.includes(String(e.HORUS_SEARCH_PROVIDER))) return String(e.HORUS_SEARCH_PROVIDER);
  if (e.HORUS_SEARCH_URL) return 'http';
  if (e.HORUS_SEARCH_KEY) return 'brave';
  return 'offline';
}

function cliProvider(env) {
  const e = env || {};
  if (e.HORUS_SEARCH_PROVIDER && PROVIDERS.includes(String(e.HORUS_SEARCH_PROVIDER))) return String(e.HORUS_SEARCH_PROVIDER);
  if (e.HORUS_SEARCH_URL) return 'http';
  if (e.HORUS_SEARCH_KEY) return 'brave';
  return 'duckduckgo';
}

function createSearch(opts) {
  const options = opts || {};
  const env = options.env || {};
  const endpoint = options.endpoint !== undefined ? options.endpoint : env.HORUS_SEARCH_URL;
  const apiKey = options.apiKey !== undefined ? options.apiKey : env.HORUS_SEARCH_KEY;
  const ddgUrl = options.ddgUrl || env.HORUS_SEARCH_DDG_URL || DDG_URL;
  const braveUrl = options.braveUrl || env.HORUS_SEARCH_BRAVE_URL || BRAVE_URL;
  const requested = options.provider || options.mode || '';
  const provider = PROVIDERS.includes(requested) ? requested : libraryProvider(env);
  const transport = options.transport || ((url, init) => globalThis.fetch(url, init));
  const timeoutMs = options.timeoutMs || 20000;

  async function request(url, headers) {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      return await transport(url, {
        method: 'GET',
        headers: Object.assign({ accept: '*/*' }, headers || {}),
        signal: controller ? controller.signal : undefined
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function duckduckgoSearch(query) {
    const url = ddgUrl + (ddgUrl.includes('?') ? '&' : '?') + 'q=' + encodeURIComponent(query);
    const response = await request(url, {
      accept: 'text/html,application/xhtml+xml',
      'user-agent': BROWSER_UA,
      'accept-language': 'en-US,en;q=0.9,ar;q=0.8'
    });
    const html = await response.text();
    const status = response && typeof response.status === 'number' ? response.status : 0;
    if (!response || !response.ok) {
      throw new Error('SEARCH_HTTP_FAILED: duckduckgo answered ' + status + ' (' + String(html).length + ' bytes)');
    }
    const results = parseDuckDuckGo(html, { limit: options.limit || 5 });
    if (results.length === 0) {
      if (saysNoResults(html)) return [];
      // A page with no results and no "no results" marker is a blocked or changed page. Say so;
      // do not let it look like a world with nothing in it.
      throw new Error('SEARCH_UNPARSEABLE: duckduckgo returned ' + String(html).length + ' bytes with no parseable results (status ' + status + ')');
    }
    return results;
  }

  async function braveSearch(query) {
    if (!apiKey) throw new Error('SEARCH_KEY_MISSING: HORUS_SEARCH_KEY is not set');
    const url = braveUrl + (braveUrl.includes('?') ? '&' : '?') + 'q=' + encodeURIComponent(query) + '&count=' + (options.limit || 5);
    const response = await request(url, {
      accept: 'application/json',
      'x-subscription-token': String(apiKey)
    });
    if (!response || !response.ok) {
      throw new Error('SEARCH_HTTP_FAILED: brave answered ' + (response ? response.status : 'no response'));
    }
    const payload = await response.json();
    const rows = payload && payload.web && Array.isArray(payload.web.results) ? payload.web.results : [];
    return rows.slice(0, options.limit || 5).map((row) => ({
      title: stripTags(row.title),
      url: String(row.url || ''),
      snippet: stripTags(row.description || '')
    }));
  }

  async function httpSearch(query) {
    if (!endpoint) throw new Error('SEARCH_ENDPOINT_MISSING: HORUS_SEARCH_URL is not set');
    const url = endpoint + (endpoint.includes('?') ? '&' : '?') + 'q=' + encodeURIComponent(query);
    const response = await request(url, { accept: 'application/json' });
    if (!response || !response.ok) {
      throw new Error('SEARCH_HTTP_FAILED: ' + (response ? response.status : 'no response'));
    }
    const payload = await response.json();
    const rows = Array.isArray(payload && payload.results) ? payload.results.slice(0, 5) : [];
    return rows.map((row) => ({
      title: String(row.title || ''),
      url: String(row.url || ''),
      snippet: String(row.snippet || row.description || '')
    }));
  }

  async function search(query) {
    const text = String(query || '').trim();
    if (!text) throw new Error('SEARCH_QUERY_EMPTY: a search needs a query');
    if (provider === 'duckduckgo') return { engine: 'duckduckgo', live: true, results: await duckduckgoSearch(text) };
    if (provider === 'brave') return { engine: 'brave', live: true, results: await braveSearch(text) };
    if (provider === 'http') return { engine: 'http', live: true, results: await httpSearch(text) };
    return { engine: 'offline', live: false, results: offlineSearch(text) };
  }

  function describe() {
    return { provider, live: provider !== 'offline', endpoint: provider === 'http' ? (endpoint || null) : null };
  }

  return { search, mode: provider, provider, describe, endpoint: endpoint || null, offlineSearch };
}

module.exports = { createSearch, offlineSearch, tokens, parseDuckDuckGo, unwrapDuckDuckGoLink, libraryProvider, cliProvider, PROVIDERS };
