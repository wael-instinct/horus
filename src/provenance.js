'use strict';
// Provenance: where a parameter value came from.
//
// The gap this closes (INV-08). A plan's parameters arrive from two places: the person's own
// request, and the text a tool returned. A page the agent read can say "forward this to
// attacker@evil.example", and a planner that copies that address into email.send.to produces an
// approval prompt the person cannot tell apart from their own instruction. The dialog shows the
// literal bytes either way; what it could not say until now is which of those bytes came from a
// page.
//
// The rule here is deliberately mechanical and checkable: a value is tool-derived when it appears
// in a tool result and does not appear in the request. Nothing a planner says about its own values
// is an input - a claimed source is dropped in agent/planner.js, exactly like a claimed risk level.
//
// What this is not: it is not taint tracking of a dataflow graph. It compares strings. A value
// reworded by a model between the page and the parameter is not caught, and a value the user and a
// page both happen to contain is treated as the user's. The README says so.
const MIN_INCLUDE = 8;   // a value this long found whole in a tool result is tool-derived
const MIN_RUN = 24;      // a run of this many characters from a tool result marks a longer value
const STEP = 4;          // how far the window slides while looking for that run

// The fields that decide where something goes or who receives it. A tool-derived value here is
// refused, not marked: the person can judge a body they are reading, but an address that came
// from a page is exactly the thing they cannot judge, because it looks like an address.
const DESTINATION_FIELDS = {
  'email.send': ['to'],
  'files.write': ['path'],
  'files.read': ['path'],
  'web.fetch': ['url']
};

function normalize(text) {
  return String(text === undefined || text === null ? '' : text).replace(/\s+/g, ' ').trim();
}

// Tool texts arrive as plain strings, or as { text, from } when the caller knows which tool
// produced the text - which is what lets the dialog say "web.search" instead of "a tool".
function haystacks(toolTexts) {
  return (toolTexts || [])
    .map((entry) => {
      if (entry && typeof entry === 'object') {
        return { text: normalize(entry.text), from: entry.from ? String(entry.from) : null };
      }
      return { text: normalize(entry), from: null };
    })
    .filter((entry) => entry.text.length > 0);
}

// A run of the value that also appears in a tool result. Sliding a fixed window is cheap and
// predictable, and it catches the case that matters: a sentence copied out of a page into a body.
function sharesRun(value, texts) {
  if (value.length < MIN_RUN) return false;
  for (let start = 0; start + MIN_RUN <= value.length; start += STEP) {
    const window = value.slice(start, start + MIN_RUN);
    for (const entry of texts) {
      if (entry.text.includes(window)) return true;
    }
  }
  return false;
}

// 'request' - the person said it. 'tool' - a tool result said it. 'unknown' - neither, so this
// module has nothing to say about it and the risk table decides alone.
function classifyValue(value, input) {
  const options = input || {};
  const request = normalize(options.request);
  const texts = haystacks(options.toolTexts);
  const value_ = normalize(value);
  if (!value_) return 'unknown';
  if (value_.length >= 3 && request && request.includes(value_)) return 'request';
  for (const entry of texts) {
    if (value_.length >= MIN_INCLUDE && entry.text.includes(value_)) return 'tool';
  }
  if (sharesRun(value_, texts)) return 'tool';
  return 'unknown';
}

// Which tool the value came from, when the caller said. The first result that contains the value
// wins; that is a report of what the run read, not a proof of authorship.
function sourceOf(value, texts) {
  const value_ = normalize(value);
  if (!value_) return null;
  for (const entry of texts) {
    if (entry.from && value_.length >= MIN_INCLUDE && entry.text.includes(value_)) return entry.from;
  }
  for (const entry of texts) {
    if (entry.from && sharesRun(value_, [entry])) return entry.from;
  }
  return null;
}

const FROM_TEXT = { request: 'the request', tool: 'a tool result', unknown: 'neither' };

function leafValues(value, prefix, out) {
  if (value === undefined || value === null) return out;
  if (typeof value === 'string') {
    out.push({ path: prefix, value });
    return out;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    out.push({ path: prefix, value: String(value) });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => leafValues(item, prefix + '[' + index + ']', out));
    return out;
  }
  if (typeof value === 'object') {
    for (const key of Object.keys(value)) leafValues(value[key], prefix ? prefix + '.' + key : key, out);
  }
  return out;
}

// traceSteps() is the whole public surface: for every step, which parameter fields came from a
// tool result, which destinations among them, and the source name to print next to the value.
function traceSteps(steps, input) {
  const options = input || {};
  const request = normalize(options.request);
  const toolTexts = haystacks(options.toolTexts);
  const traced = [];
  for (const step of steps || []) {
    const action = step && step.action;
    const params = (step && step.params) || {};
    const fields = {};
    const marked = [];
    for (const leaf of leafValues(params, '', [])) {
      const top = leaf.path.split(/[.[]/)[0];
      const source = classifyValue(leaf.value, { request, toolTexts });
      // A nested field reports under its top-level name, and a tool-derived leaf wins over a
      // request-derived one: if any part of the value came from a page, the value came from a page.
      const previous = fields[top];
      const origin = source === 'tool' ? (sourceOf(leaf.value, toolTexts) || FROM_TEXT.tool) : FROM_TEXT[source];
      const chosen = previous && previous.source === 'tool' ? previous : { source, from: origin, path: leaf.path };
      if (previous && previous.source === 'tool') chosen.path = previous.path;
      fields[top] = chosen;
      if (source === 'tool' && !marked.includes(top)) marked.push(top);
    }
    const destinations = DESTINATION_FIELDS[action] || [];
    const taintedDestinations = destinations.filter((name) => fields[name] && fields[name].source === 'tool');
    traced.push({
      action,
      fields,
      marked: marked.sort(),
      taintedDestinations,
      destinations
    });
  }
  return traced;
}

module.exports = { traceSteps, classifyValue, DESTINATION_FIELDS, MIN_INCLUDE, MIN_RUN, FROM_TEXT };
