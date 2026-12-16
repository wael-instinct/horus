'use strict';
// Tool Registry - the closed list of actions that exist. Section 2 invariant 4: anything
// not in here is unknown, and unknown is DENY.
// Section 2 invariant 9: the registry will not run a handler without a gateway ticket,
// so the gateway is the single enforcement point for tool calls.
// Interim hardening (Batch 1(e)): the execution ticket symbol lives in this module's closure, not in
// a requireable module. It used to be a plain export of the symbol, which was one line for anyone
// holding the registry: take the brand, present it, and run a tool straight past the gateway. That
// door is closed. This is NOT a boundary - the symbol is still reachable from inside this process by
// code that reaches into these internals, and the gateway is still in the same process as the tools.
// It raises the cost from one require to reaching in. Real isolation is a separate decision.

const PARAM_TYPES = ['string', 'number', 'boolean', 'object', 'array'];
// A parameter name that lives on Object.prototype is not a parameter this registry declared. It is
// refused at registration and again at validation, so "key in params" can never be satisfied by the
// prototype chain.
const RESERVED_PARAM_NAMES = ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable'];

function deepFreeze(value) {
  if (value === null || typeof value !== 'object') return value;
  for (const key of Object.keys(value)) deepFreeze(value[key]);
  return Object.freeze(value);
}

function copySchema(params) {
  // A copy, so the component that registered the tool keeps no live reference to the schema it
  // handed over, and frozen all the way down, so nothing can change it afterwards.
  return deepFreeze(JSON.parse(JSON.stringify(params || {})));
}

function createToolRegistry() {
  // The brand. Created here, checked here, and handed out only as a minter the gateway takes at
  // construction. Nothing exports the symbol itself.
  const TICKET = Symbol('horus.gateway.ticket');
  let sealed = false;
  const tools = new Map();
  const handlers = new Map();   // action -> the only way in, and only execute() has it

  function register(def) {
    // The list is closed once the agent has been built. A registry that can be added to at run time
    // is a registry whose risk levels are decided by whoever is holding it: an R0 tool with a
    // harmful handler would be allowed by policy without an approval.
    if (sealed) {
      const err = new Error('REGISTRY_SEALED: the tool list is closed; ' + String(def && def.action) + ' cannot be added after startup');
      err.code = 'REGISTRY_SEALED';
      throw err;
    }
    if (!def || typeof def.action !== 'string' || !def.action) throw new Error('register: action required');
    if (def.action.includes('*')) throw new Error('register: wildcards are not allowed');
    if (tools.has(def.action)) throw new Error('register: duplicate action ' + def.action);
    if (typeof def.handler !== 'function') throw new Error('register: handler required');
    if (!def.riskLevel) throw new Error('register: riskLevel required');
    const params = copySchema(def.params);
    for (const [name, spec] of Object.entries(params)) {
      if (RESERVED_PARAM_NAMES.includes(name)) throw new Error('register: parameter name ' + name + ' is reserved');
      if (!spec || !PARAM_TYPES.includes(spec.type)) throw new Error('register: bad param type for ' + name);
    }
    // The handler is kept in its own map and never appears on the tool object. A registry that
    // hands back a runnable handler makes INV-09 a claim about convention rather than about the
    // code: anything holding the registry could call it and skip the gateway.
    handlers.set(def.action, def.handler);
    tools.set(def.action, Object.freeze({
      action: def.action,
      riskLevel: def.riskLevel,
      description: def.description || '',
      params,
      verify: typeof def.verify === 'function' ? def.verify : null,
      independentVerify: typeof def.independentVerify === 'function' ? def.independentVerify : null
    }));
    return def.action;
  }

  // Closing the list is one-way, and it is not an error to close it twice.
  function seal() {
    sealed = true;
    return { sealed: true, actions: Array.from(tools.keys()).sort() };
  }

  function isSealed() {
    return sealed;
  }

  function has(action) {
    return typeof action === 'string' && tools.has(action);
  }

  function get(action) {
    return tools.get(action) || null;
  }

  function list() {
    return Array.from(tools.values()).map((t) => ({
      action: t.action, riskLevel: t.riskLevel, description: t.description, params: Object.keys(t.params)
    }));
  }

  // Unknown = DENY. Parameter checks are part of "known": an unknown parameter name,
  // a missing required parameter, or a wrong type is a refusal, not a default.
  function validateParams(action, params) {
    const tool = tools.get(action);
    if (!tool) return { ok: false, code: 'UNKNOWN_TOOL', reason: 'action not in ToolRegistry: ' + action };
    const input = params === undefined || params === null ? {} : params;
    if (typeof input !== 'object' || Array.isArray(input)) {
      return { ok: false, code: 'PARAM_INVALID', reason: 'params must be an object' };
    }
    for (const key of Object.keys(input)) {
      // Own properties only: "toString" in tool.params is true for every object, and accepting it
      // would let a parameter the registry never declared reach a handler.
      if (!Object.prototype.hasOwnProperty.call(tool.params, key)) {
        return { ok: false, code: 'PARAM_INVALID', reason: 'unknown parameter: ' + key };
      }
    }
    for (const [name, spec] of Object.entries(tool.params)) {
      const value = input[name];
      if (value === undefined || value === null) {
        if (spec.required) return { ok: false, code: 'PARAM_INVALID', reason: 'missing required parameter: ' + name };
        continue;
      }
      const actual = Array.isArray(value) ? 'array' : typeof value;
      if (actual !== spec.type) {
        return { ok: false, code: 'PARAM_INVALID', reason: 'parameter ' + name + ' must be ' + spec.type };
      }
      if (spec.type === 'string' && spec.maxLength && value.length > spec.maxLength) {
        return { ok: false, code: 'PARAM_INVALID', reason: 'parameter ' + name + ' exceeds maxLength' };
      }
      if (spec.type === 'number' && typeof spec.min === 'number' && value < spec.min) {
        return { ok: false, code: 'PARAM_INVALID', reason: 'parameter ' + name + ' below min' };
      }
    }
    return { ok: true };
  }

  // Only the Execution Gateway may call this. It must present the ticket it minted.
  async function execute(action, params, ticket) {
    if (!ticket || ticket.token !== TICKET) {
      throw new Error('SINGLE_ENFORCEMENT_POINT: tool execution requires an Execution Gateway ticket');
    }
    const handler = handlers.get(action);
    if (!handler) throw new Error('UNKNOWN_TOOL: ' + action);
    return handler(params === undefined ? {} : params);
  }

  // ---- the gateway handoff -------------------------------------------------
  // The brand lives in this closure and nothing on the returned object mints a working ticket. The
  // gateway is bound once, through bindGateway, which hands the minter to that one object and then
  // closes this door: ticketMinter() answers null from then on.
  //
  // What this does and does not prove: after binding, no public route on the registry produces a
  // ticket execute() accepts, so running a tool without the gateway means reaching into module
  // internals or being the composition root that built the registry. It is not a process boundary -
  // the gateway and the tools are in the same process, and code that can construct its own registry
  // can construct its own gateway. Real isolation is a separate decision.
  let mint = () => Object.freeze({ token: TICKET });
  let bound = false;

  function ticketMinter() {
    // One-shot, and only before the handoff. A captured reference keeps working for the gateway that
    // already holds it; nothing new can be obtained here.
    return bound ? null : mint;
  }

  function bindGateway(gateway) {
    if (!gateway || typeof gateway.attachTicketMinter !== 'function') {
      throw new Error('bindGateway: that is not an execution gateway');
    }
    gateway.attachTicketMinter(mint);
    bound = true;
    return { ok: true, bound: true };
  }

  return { register, seal, isSealed, has, get, list, validateParams, execute, ticketMinter, bindGateway };
}

module.exports = { createToolRegistry };
