'use strict';
// The model client: any OpenAI-compatible endpoint, the user's own key, from the environment.
//
// No key is bundled, stored, logged or written anywhere. The key is read once from the
// environment and lives in this closure; describe() returns the endpoint and the model name and
// never the key, and a test asserts the key never reaches the ledger or the console.
//
//   HORUS_MODEL_KEY       (or OPENAI_API_KEY)   the key. Not set means scripted mode.
//   HORUS_MODEL_BASE_URL  default https://api.openai.com/v1
//   HORUS_MODEL_NAME      default gpt-4o-mini
const { createHttpTransport } = require('./model.http');

const DEFAULT_BASE_URL = 'https://api.openai.com/v1';
const DEFAULT_MODEL = 'gpt-4o-mini';

function createModelClient(opts) {
  const options = opts || {};
  const env = options.env || {};
  const baseUrl = String(options.baseUrl || env.HORUS_MODEL_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const apiKey = options.apiKey !== undefined
    ? options.apiKey
    : (env.HORUS_MODEL_KEY || env.OPENAI_API_KEY || '');
  const model = options.model || env.HORUS_MODEL_NAME || DEFAULT_MODEL;
  // Node's own http/https, so nothing has to be installed. Tests inject a transport, and the
  // browser build swaps this module for web/model.none.js.
  const transport = options.transport || createHttpTransport();
  const timeoutMs = options.timeoutMs || 60000;

  function configured() {
    return typeof apiKey === 'string' && apiKey.length > 0;
  }

  function describe() {
    return { mode: 'model', baseUrl, model, keyPresent: configured() };
  }

  async function complete(input) {
    const req = input || {};
    if (!configured()) throw new Error('MODEL_KEY_MISSING: no key in HORUS_MODEL_KEY or OPENAI_API_KEY');
    const url = baseUrl + '/chat/completions';
    const body = {
      model,
      messages: req.messages || [],
      temperature: req.temperature === undefined ? 0 : req.temperature,
      max_tokens: req.maxTokens || 900
    };
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    let response;
    try {
      response = await transport(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer ' + apiKey
        },
        body: JSON.stringify(body),
        signal: controller ? controller.signal : undefined
      });
    } catch (err) {
      // Never rethrow an error object that could carry the request headers.
      throw new Error('MODEL_UNREACHABLE: ' + String(err && err.message ? err.message : err).slice(0, 200));
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!response || !response.ok) {
      let detail = '';
      try {
        detail = String(await response.text()).slice(0, 300);
      } catch (err) {
        detail = '';
      }
      throw new Error('MODEL_HTTP_' + (response ? response.status : 'NONE') + ': ' + detail);
    }
    const payload = await response.json();
    const choice = payload && payload.choices && payload.choices[0];
    const text = choice && choice.message && choice.message.content ? String(choice.message.content) : '';
    if (!text) throw new Error('MODEL_EMPTY: the endpoint returned no message content');
    return { text, model: payload.model || model, usage: payload.usage || null };
  }

  return { configured, describe, complete, baseUrl, model };
}

module.exports = { createModelClient, DEFAULT_BASE_URL, DEFAULT_MODEL };
