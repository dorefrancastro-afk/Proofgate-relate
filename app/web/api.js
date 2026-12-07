const prefix = '/api/v1';
const digest = /^[a-f0-9]{64}$/;
const safeCode = /^[A-Z][A-Z0-9_]{0,63}$/;
const safeRequestId = /^[a-f0-9]{32}$/;
const actionFields = ['session_id', 'action_id', 'proposal_id', 'scope_id', 'action_revision', 'payload_hash'];
const decisionFields = ['session_id', 'action_id', 'action_revision', 'payload_hash'];
const historyFields = [...decisionFields, 'scope_id'];
const historyLimit = 10;
const receiptFields = ['action_id', 'proposal_id', 'action_revision', 'payload_hash'];
const errorCopy = {
  API_UNAVAILABLE: 'The local API did not confirm a result.',
  INVALID_RESPONSE: 'The local API returned an unconfirmed response.',
  INVALID_TARGET: 'Refresh the action to review its exact revision.',
  INVALID_COMMAND: 'The request did not meet the requirements for this operation.',
  SESSION_REQUIRED: 'Load the local demo session first.',
  SESSION_CHANGED: 'The demo identity or session changed. Refresh and try again.',
  REQUEST_IN_PROGRESS: 'Another local session or write request is in progress.',
  INVALID_CAPABILITY: 'The local demo session needs to be refreshed.',
  INVALID_CSRF: 'The local demo session needs to be refreshed.',
  REFERENCE_MISSING: 'This resource is unavailable in the current session and scope.',
  IMPACT_UNAVAILABLE: 'No durable impact report is available for this change.',
  NETWORK_ERROR: 'The connection to the local API was interrupted.',
  UNAUTHORIZED: 'The current demo identity cannot perform this operation.',
  VERSION_CONFLICT: 'The action revision changed. Review the refreshed details.',
  DUPLICATE_KEY_CONFLICT: 'The local API rejected the binding for this attempt.',
  NOT_IMPLEMENTED: 'This operation is unavailable in the local demo.',
};

export class ApiError extends Error {
  constructor(code, status = 0, {requestId = null, uncertainty = false} = {}) {
    super(Object.hasOwn(errorCopy, code) ? errorCopy[code] : 'The local API did not complete the request.');
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.requestId = requestId;
    this.uncertainty = uncertainty;
  }
}

function invalidResponse(uncertainty = false) {
  return new ApiError('INVALID_RESPONSE', 0, {uncertainty});
}

function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function identifier(value) {
  return typeof value === 'string' && value !== '.' && value !== '..'
    && /^[^\s/\\\u0000-\u001f\u007f]{1,128}$/u.test(value);
}

function routeId(value) {
  if (!identifier(value)) throw new ApiError('INVALID_TARGET');
  try {
    return encodeURIComponent(value);
  } catch {
    throw new ApiError('INVALID_TARGET');
  }
}

function positiveInteger(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function matches(left, right, fields) {
  return object(left) && object(right) && fields.every(field => left[field] === right[field]);
}

export function actionTarget(row) {
  if (!object(row) || !actionFields.slice(0, 4).every(field => identifier(row[field]))
    || !positiveInteger(row.action_revision) || typeof row.payload_hash !== 'string' || !digest.test(row.payload_hash)) {
    throw new ApiError('INVALID_TARGET');
  }
  return Object.freeze(Object.fromEntries(actionFields.map(field => [field, row[field]])));
}

export function sameTarget(left, right) {
  return matches(left, right, actionFields);
}

function boundReceipt(target, receipt) {
  return matches(target, receipt, receiptFields) && identifier(receipt.receipt_id)
    && identifier(receipt.effect_id) && identifier(receipt.decision_id)
    && positiveInteger(receipt.recorded_sequence);
}

export function confirmedReceipt(row, target) {
  if (!sameTarget(row, target) || row.action_state !== 'EXECUTED' || !boundReceipt(target, row.receipt)) return null;
  const {decision, receipt} = row;
  if (!matches(decision, target, decisionFields) || decision.decision_id !== row.current_decision_id
    || receipt.decision_id !== decision.decision_id || receipt.receipt_id !== row.receipt_id
    || decision.evaluation_operation !== 'EXECUTE' || decision.status !== 'VALIDATED'
    || decision.coverage_status !== 'COMPLETE' || typeof decision.effective_at !== 'string'
    || !Number.isFinite(Date.parse(decision.effective_at))
    || receipt.effective_at !== decision.effective_at) return null;
  return receipt;
}

function historyEntry(entry, target, current) {
  return matches(entry, target, historyFields) && identifier(entry.decision_id) && entry.decision_id !== current.decision_id
    && positiveInteger(entry.decision_sequence) && entry.decision_sequence < current.decision_sequence
    && ['VALIDATED', 'BLOCKED', 'REVIEW_REQUIRED'].includes(entry.status)
    && typeof entry.effective_at === 'string' && entry.effective_at.endsWith('Z')
    && Number.isFinite(Date.parse(entry.effective_at))
    && typeof entry.knowledge_cutoff_sequence === 'string'
    && /^(0|[1-9][0-9]{0,18})$/.test(entry.knowledge_cutoff_sequence)
    && BigInt(entry.knowledge_cutoff_sequence) <= 9223372036854775807n;
}

export function priorDecisions(detail, evidence) {
  const history = evidence?.history;
  const current = detail?.decision;
  if (!['RECORDED', 'PARTIAL'].includes(history?.status) || !Array.isArray(history.entries)
    || history.entries.length === 0 || history.entries.length > historyLimit || !sameTarget(detail, evidence)
    || !matches(current, detail, decisionFields) || !matches(evidence.decision, detail, decisionFields)
    || current.decision_id !== detail.current_decision_id || current.decision_id !== evidence.current_decision_id
    || !identifier(current.decision_id) || !positiveInteger(current.decision_sequence)
    || !Number.isSafeInteger(current.knowledge_cutoff_sequence) || current.knowledge_cutoff_sequence < 0
    || typeof current.effective_at !== 'string' || !Number.isFinite(Date.parse(current.effective_at))
    || !matches(current, evidence.decision, ['decision_id', 'decision_sequence', 'effective_at', 'knowledge_cutoff_sequence'])) {
    return null;
  }
  const priorCount = current.decision_sequence - 1;
  if (history.entries.length > priorCount
    || (history.status === 'RECORDED') !== (history.entries.length === priorCount)) return null;
  if (!history.entries.every(entry => historyEntry(entry, detail, current))
    || new Set(history.entries.map(entry => entry.decision_id)).size !== history.entries.length
    || new Set(history.entries.map(entry => entry.decision_sequence)).size !== history.entries.length) return null;
  return history;
}

function identityFrom(body) {
  const {alias, session_id, scopes, permissions} = body;
  if (!identifier(alias) || !identifier(session_id) || !Array.isArray(scopes) || !Array.isArray(permissions)
    || !scopes.every(identifier) || !permissions.every(item => typeof item === 'string' && safeCode.test(item))) {
    throw invalidResponse();
  }
  return Object.freeze({alias, session_id, scopes: Object.freeze([...scopes]), permissions: Object.freeze([...permissions])});
}

function pagination({page = 1, pageSize = 50} = {}) {
  if (!positiveInteger(page) || !positiveInteger(pageSize) || pageSize > 100) throw new ApiError('INVALID_COMMAND');
  return `?${new URLSearchParams({page, page_size: pageSize})}`;
}

function opaqueCursor(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 149;
}

function validChangePage(body, identity, pageSize, cursor) {
  const cut = body.knowledge_cutoff_sequence;
  if (body.session_id !== identity.session_id || body.page_size !== pageSize || !positiveInteger(body.page)
    || (cursor === null ? body.page !== 1 : body.page < 2)
    || typeof cut !== 'string' || !/^(0|[1-9][0-9]{0,18})$/.test(cut) || BigInt(cut) > 9223372036854775807n
    || !Array.isArray(body.items) || body.items.length > pageSize || (cursor !== null && !body.items.length)
    || typeof body.has_more !== 'boolean'
    || (body.has_more ? !opaqueCursor(body.next_cursor) || body.items.length !== pageSize : body.next_cursor !== null)) {
    return false;
  }
  const ids = new Set();
  let previous = BigInt(cut) + 1n;
  for (const item of body.items) {
    if (!identifier(item?.event_id) || ids.has(item.event_id)
      || (item.scope_id !== null && !identity.scopes.includes(item.scope_id))
      || !positiveInteger(item.recorded_sequence) || BigInt(item.recorded_sequence) >= previous) return false;
    previous = BigInt(item.recorded_sequence);
    ids.add(item.event_id);
  }
  return true;
}

function failureCode(body) {
  const candidate = body?.error?.code;
  return typeof candidate === 'string' && safeCode.test(candidate) ? candidate : 'API_UNAVAILABLE';
}

function responseRequestId(response) {
  const rawId = response.headers.get('x-request-id');
  return safeRequestId.test(rawId ?? '') ? rawId : null;
}

function failure(body, response, execution) {
  return new ApiError(failureCode(body), response.status, {
    requestId: responseRequestId(response),
    uncertainty: execution && (response.status >= 500 || body?.effect_outcome === 'UNKNOWN'),
  });
}

async function request(fetcher, path, {method = 'GET', headers = {}, payload, execution = false} = {}) {
  const options = {method, headers: {...headers}, credentials: 'same-origin', mode: 'same-origin',
    cache: 'no-store', redirect: 'error'};
  if (payload !== undefined) {
    options.headers['content-type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetcher(prefix + path, options);
  } catch {
    throw new ApiError('NETWORK_ERROR', 0, {uncertainty: execution});
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) throw failure(body, response, execution);
  if (!object(body) || body.effect_outcome === 'UNKNOWN') throw invalidResponse(execution);
  const requestId = responseRequestId(response);
  return requestId ? {...body, request_id: requestId} : body;
}

function hasRecordedEffect(body, target) {
  const receipt = body.receipt;
  return ['CREATED', 'EXISTING'].includes(body.effect_outcome) && body.action_state === 'EXECUTED'
    && boundReceipt(target, receipt) && receipt.decision_id === body.decision.decision_id
    && receipt.recorded_sequence === body.recorded_sequence;
}

function confirmsNoEffect(body) {
  return body.effect_outcome === 'NONE' && body.receipt === null && body.action_state !== 'EXECUTED';
}

function executionResult(body, target) {
  if (!matches(body.decision, target, decisionFields)) throw invalidResponse(true);
  if (!confirmsNoEffect(body) && !hasRecordedEffect(body, target)) {
    throw invalidResponse(true);
  }
  return body;
}

function selectedIdentity(body, alias, prior) {
  const next = identityFrom(body);
  if (alias !== undefined && (next.alias !== alias || next.session_id !== prior.session_id)) throw invalidResponse();
  if (typeof body.csrf_token !== 'string' || !body.csrf_token) throw invalidResponse();
  return next;
}

class DemoHttpClient {
  #fetcher;
  #identity = null;
  #csrf = null;
  #authPending = false;
  #activeWrites = 0;

  constructor(fetcher) {
    this.#fetcher = fetcher;
  }

  get identity() {
    return this.#identity;
  }

  clearIdentity() {
    this.#identity = null;
    this.#csrf = null;
  }

  context(permission) {
    if (this.#authPending) throw new ApiError('REQUEST_IN_PROGRESS');
    if (!this.#identity) throw new ApiError('SESSION_REQUIRED');
    if (permission && !this.#identity.permissions.includes(permission)) throw new ApiError('UNAUTHORIZED', 403);
    return this.#identity;
  }

  brokerOptions(alias) {
    const headers = {'x-proofgate-browser': '1'};
    if (alias === undefined) return {headers};
    const current = this.context();
    if (!identifier(alias)) throw new ApiError('INVALID_COMMAND');
    headers['x-proofgate-session'] = current.session_id;
    headers['x-csrf-token'] = this.#csrf;
    return {method: 'POST', headers, payload: {alias}};
  }

  async broker(alias) {
    if (this.#authPending || this.#activeWrites) throw new ApiError('REQUEST_IN_PROGRESS');
    const options = this.brokerOptions(alias);
    const path = alias === undefined ? '/browser/session' : '/browser/identity';
    this.#authPending = true;
    try {
      const body = await request(this.#fetcher, path, options);
      this.#identity = selectedIdentity(body, alias, this.#identity);
      this.#csrf = body.csrf_token;
      return this.#identity;
    } catch (error) {
      this.clearIdentity();
      throw error;
    } finally {
      this.#authPending = false;
    }
  }

  async read(path, permission, validate) {
    const current = this.context(permission);
    const headers = {'x-proofgate-session': current.session_id};
    const body = await request(this.#fetcher, path, {headers});
    if (current !== this.#identity) throw new ApiError('SESSION_CHANGED');
    return validate ? validate(body, current) : body;
  }

  async write(path, permission, payload, key) {
    const current = this.context(permission);
    const headers = {'x-proofgate-session': current.session_id, 'x-csrf-token': this.#csrf};
    const execution = permission === 'EXECUTE';
    if (execution) {
      if (typeof key !== 'string' || !/^[!-~]{1,128}$/.test(key)) throw new ApiError('INVALID_COMMAND');
      headers['idempotency-key'] = key;
    }
    this.#activeWrites += 1;
    try {
      return await request(this.#fetcher, path, {method: 'POST', headers, payload, execution});
    } finally {
      this.#activeWrites -= 1;
    }
  }

  scopedTarget(row, permission) {
    const current = this.context(permission);
    const target = actionTarget(row);
    if (target.session_id !== current.session_id || !current.scopes.includes(target.scope_id)) {
      throw new ApiError('REFERENCE_MISSING', 404);
    }
    return target;
  }

  async action(id, evidence = false) {
    const path = `/actions/${routeId(id)}${evidence ? '/evidence' : ''}`;
    return this.read(path, evidence ? 'GET_EVIDENCE' : 'GET_ACTION', (body, current) => {
      const target = actionTarget(body);
      if (target.session_id !== current.session_id || target.action_id !== id || !current.scopes.includes(target.scope_id)) {
        throw invalidResponse();
      }
      return body;
    });
  }

  async page(path, permission, options) {
    return this.read(path + pagination(options), permission, (body, current) => {
      if (body.session_id !== current.session_id || !Array.isArray(body.items)) throw invalidResponse();
      return body;
    });
  }

  async actionWrite(operation, row, key) {
    const target = this.scopedTarget(row, operation);
    const {action_id, proposal_id, action_revision, payload_hash} = target;
    const terms = {action_revision, payload_hash};
    if (operation === 'APPROVE') {
      const approval = await this.write('/approvals', operation, {...terms, action_id, proposal_id, intent: 'APPROVE'});
      if (!matches(approval, target, decisionFields) || approval.proposal_id !== proposal_id) throw invalidResponse();
      return approval;
    }
    const body = await this.write(`/actions/${routeId(action_id)}/${operation.toLowerCase()}`, operation, terms, key);
    if (operation === 'EXECUTE') return executionResult(body, target);
    if (!matches(body, target, decisionFields)) throw invalidResponse();
    return body;
  }

  getSession() {
    return this.read('/demo/session', null, (body, current) => {
      const observed = identityFrom(body);
      if (observed.session_id !== current.session_id || observed.alias !== current.alias) throw invalidResponse();
      return observed;
    });
  }

  async getImpact(id) {
    return this.read(`/changes/${routeId(id)}/impact`, 'GET_IMPACT', (body, current) => {
      if (body.session_id !== current.session_id || body.change_id !== id) throw invalidResponse();
      return body;
    });
  }

  async changes({pageSize = 100, cursor = null} = {}) {
    if (!positiveInteger(pageSize) || pageSize > 100 || (cursor !== null && !opaqueCursor(cursor))) {
      throw new ApiError('INVALID_COMMAND');
    }
    const params = new URLSearchParams({page_size: pageSize});
    if (cursor !== null) params.set('cursor', cursor);
    return this.read(`/changes?${params}`, 'LIST_CHANGES', (body, current) => {
      if (!validChangePage(body, current, pageSize, cursor)) throw invalidResponse();
      return body;
    });
  }

  async resetScenario(scenario) {
    const prior = this.context('RESET_SCENARIO');
    const body = await this.write('/sessions/reset', 'RESET_SCENARIO', {scenario});
    if (body.previous_session_id !== prior.session_id || !identifier(body.session_id)
      || body.session_id === prior.session_id || body.scenario !== scenario) throw invalidResponse();
    this.clearIdentity();
    return body;
  }
}

export function createApi({fetcher = globalThis.fetch} = {}) {
  const client = new DemoHttpClient(fetcher);
  return Object.freeze({
    get identity() { return client.identity; },
    bootstrap: () => client.broker(),
    selectIdentity: alias => client.broker(alias),
    getSession: () => client.getSession(),
    listActions: options => client.page('/actions', 'LIST_ACTIONS', options),
    getAction: id => client.action(id),
    getEvidence: id => client.action(id, true),
    listChanges: options => client.changes(options),
    getImpact: id => client.getImpact(id),
    getExperiments: () => client.read('/experiments', 'EXPERIMENTS'),
    createProposal: body => client.write('/proposals', 'PROPOSE', body),
    publishSource: async (id, body) => client.write(`/sources/${routeId(id)}/versions`, 'PUBLISH_SOURCE', body),
    revokeSource: async (id, body) => client.write(`/sources/${routeId(id)}/revocations`, 'REVOKE_SOURCE', body),
    verify: row => client.actionWrite('VERIFY', row),
    approve: row => client.actionWrite('APPROVE', row),
    cancel: row => client.actionWrite('CANCEL', row),
    execute: (row, key) => client.actionWrite('EXECUTE', row, key),
    startAgentRun: () => client.write('/agent-runs', 'AGENT_RUNS_UNAVAILABLE'),
    resetScenario: scenario => client.resetScenario(scenario),
  });
}
