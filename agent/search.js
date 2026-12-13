'use strict';
// The search transport behind the web.search tool. Two modes, one shape:
//   offline - searches agent/corpus.json, a bundled sample index. No network at all. Default.
//   http    - asks a search endpoint you host yourself, HORUS_SEARCH_URL, and expects
//             {"results":[{"title","url","snippet"}]} back. The only network the search tool
//             makes, and it is off unless you set the variable.
// A failure throws: the gateway turns that into a tool error, the task stops. A search that
// silently returns nothing would look like an empty world, not a broken pipe.
const corpus = require('./corpus.json');

const TASHKEEL = /[\u0610-\u061A\u064B-\u0652\u0670\u06D6-\u06ED\u0640]/g;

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

function createSearch(opts) {
  const options = opts || {};
  const env = options.env || {};
  const endpoint = options.endpoint !== undefined ? options.endpoint : env.HORUS_SEARCH_URL;
  const mode = options.mode || (endpoint ? 'http' : 'offline');
  const transport = options.transport || ((url, init) => globalThis.fetch(url, init));
  const timeoutMs = options.timeoutMs || 15000;

  async function httpSearch(query) {
    if (!endpoint) throw new Error('SEARCH_ENDPOINT_MISSING: HORUS_SEARCH_URL is not set');
    const url = endpoint + (endpoint.includes('?') ? '&' : '?') + 'q=' + encodeURIComponent(query);
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    let response;
    try {
      response = await transport(url, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal: controller ? controller.signal : undefined
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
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
    if (mode === 'http') return { engine: 'http', results: await httpSearch(text) };
    return { engine: 'offline', results: offlineSearch(text) };
  }

  return { search, mode, endpoint: endpoint || null, offlineSearch };
}

module.exports = { createSearch, offlineSearch, tokens };
