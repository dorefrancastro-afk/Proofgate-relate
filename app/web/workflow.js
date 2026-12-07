import {ApiError, actionTarget, confirmedReceipt, sameTarget} from './api.js';

const terminal = new Set(['EXECUTED', 'CANCELLED']);
const executionCopy = {
  submitting: 'Submitting simulation.',
  unknown: 'Outcome uncertain. Check the recorded result before retrying.',
  reconciling: 'Outcome uncertain. Checking the recorded result.',
  retry_ready: 'No receipt was found for this revision. Retry the same attempt to check the durable result.',
  confirmed: 'Simulation receipt confirmed.',
  none: 'The API confirmed that no simulated effect was created.',
  conflict: 'The attempt could not be matched to this revision. Review the current action.',
};

function fault(error) {
  return error instanceof ApiError ? error : new ApiError('API_UNAVAILABLE');
}

function closeEnough(detail, evidence) {
  return sameTarget(detail, evidence) && detail.current_decision_id === evidence.current_decision_id
    && detail.action_state === evidence.action_state && detail.receipt_id === evidence.receipt_id;
}

function emptySelection(identity = null) {
  return {
    identity, actionId: null, detail: null, evidence: null, target: null,
    loading: false, stale: false, error: null, evidenceError: null, requiresReview: false,
    outcome: null,
  };
}

function attemptIdentity(identity, id) {
  return JSON.stringify([identity.session_id, identity.alias, id]);
}

function visibleTarget(identity, id, row) {
  const target = actionTarget(row);
  if (target.action_id !== id || target.session_id !== identity.session_id || !identity.scopes.includes(target.scope_id)) {
    throw new ApiError('INVALID_RESPONSE');
  }
  return target;
}

function executionStatus(status = 'idle', receipt = null) {
  return {status, message: Object.hasOwn(executionCopy, status) ? executionCopy[status] : null, receipt};
}

function availableTarget(view, busy) {
  return view.target !== null && !view.loading && !view.stale && !busy && !view.requiresReview;
}

function canReconcile(pending, busy, allowed) {
  return Boolean(pending && !busy && allowed('GET_ACTION') && pending.status !== 'submitting');
}

function canRetry(pending, view, usable, allowed) {
  return Boolean(pending && usable && pending.status === 'retry_ready' && allowed('EXECUTE')
    && sameTarget(pending.target, view.target) && !terminal.has(view.detail.action_state));
}

function actionCommands(writable, detail, allowed) {
  return {
    verify: writable && allowed('VERIFY'),
    approve: writable && allowed('APPROVE'),
    cancel: writable && allowed('CANCEL'),
    execute: writable && detail.action_state === 'VALIDATED' && allowed('EXECUTE'),
  };
}

class ActionWorkflow {
  #api;
  #newKey;
  #selection = emptySelection();
  #busy = false;
  #listeners = new Set();
  #attempts = new Map();

  constructor(api, newKey) {
    this.#api = api;
    this.#newKey = newKey;
  }

  attempt(view) {
    if (!view.identity || !view.actionId) return null;
    const pending = this.#attempts.get(attemptIdentity(view.identity, view.actionId));
    return pending && view.identity.scopes.includes(pending.target.scope_id) ? pending : null;
  }

  capabilities(view, pending) {
    const usable = availableTarget(view, this.#busy);
    const writable = usable && !terminal.has(view.detail?.action_state) && !pending;
    const allowed = permission => view.identity?.permissions.includes(permission) === true;
    return {
      ...actionCommands(writable, view.detail, allowed),
      reconcileExecution: canReconcile(pending, this.#busy, allowed),
      retryExecution: canRetry(pending, view, usable, allowed),
    };
  }

  snapshot() {
    const view = this.#selection;
    const {target, outcome, ...publicState} = view;
    const pending = this.attempt(view);
    const receipt = confirmedReceipt(view.detail, target);
    let execution = outcome ?? executionStatus();
    if (receipt) execution = executionStatus('confirmed', receipt);
    if (pending) execution = executionStatus(pending.status);
    return {...publicState, busy: this.#busy, execution, can: this.capabilities(view, pending)};
  }

  emit() {
    const observed = this.snapshot();
    for (const listener of this.#listeners) listener(observed);
  }

  assign(view, changes) {
    if (this.#selection !== view) return false;
    Object.assign(view, changes);
    this.emit();
    return true;
  }

  setIdentity(identity) {
    if (identity) {
      for (const [key, pending] of this.#attempts) {
        if (pending.target.session_id !== identity.session_id) this.#attempts.delete(key);
      }
    }
    this.#selection = emptySelection(identity);
    this.emit();
  }

  acceptDetail(view, row) {
    const target = visibleTarget(view.identity, view.actionId, row);
    const detail = Object.freeze({...row});
    return {target, detail, stale: false};
  }

  async load(view) {
    this.assign(view, {loading: true});
    const [summary, evidence] = await Promise.allSettled([
      this.#api.getAction(view.actionId), this.#api.getEvidence(view.actionId),
    ]);
    if (this.#selection !== view) return null;
    try {
      if (summary.status === 'rejected') throw summary.reason;
      const observed = this.acceptDetail(view, summary.value);
      const paired = evidence.status === 'fulfilled' && closeEnough(observed.detail, evidence.value);
      const evidenceError = paired ? null : fault(evidence.reason ?? new ApiError('INVALID_RESPONSE'));
      const outcome = sameTarget(view.target, observed.target) ? view.outcome : null;
      this.assign(view, {...observed, loading: false, error: null, outcome,
        evidence: paired ? evidence.value : null, evidenceError});
      return view.detail;
    } catch (error) {
      this.assign(view, {loading: false, stale: view.detail !== null, error: fault(error)});
      return null;
    }
  }

  async selectAction(id) {
    const current = this.#selection;
    if (!current.identity) return null;
    const prior = current.actionId === id ? current : emptySelection(current.identity);
    const view = {...prior, actionId: id, loading: true};
    this.#selection = view;
    return this.load(view);
  }

  async conflict(view, error) {
    if (!this.assign(view, {requiresReview: true, error: fault(error)})) return;
    await this.load(view);
  }

  acknowledgeRevision() {
    const view = this.#selection;
    if (view.loading || view.stale || !view.target) return;
    this.assign(view, {requiresReview: false});
  }

  async actionWrite(operation) {
    if (!this.snapshot().can[operation]) return null;
    const view = this.#selection;
    this.#busy = true;
    this.assign(view, {error: null});
    try {
      const result = await this.#api[operation](view.target);
      if (this.#selection !== view) return null;
      await this.load(view);
      return this.#selection === view ? result : null;
    } catch (error) {
      if (error.status === 409) await this.conflict(view, error);
      else this.assign(view, {error: fault(error)});
      return null;
    } finally {
      this.#busy = false;
      this.emit();
    }
  }

  observedRecovery(pending, view, observed) {
    const receipt = confirmedReceipt(observed.detail, pending.target);
    if (receipt) {
      this.#attempts.delete(pending.identity);
      this.assign(view, {...observed, outcome: executionStatus('confirmed', receipt)});
      return receipt;
    }
    if (!sameTarget(observed.target, pending.target)) {
      pending.status = 'conflict';
      this.assign(view, {...observed, requiresReview: true});
      return null;
    }
    const noReceipt = observed.detail.receipt === null && observed.detail.receipt_id === null;
    pending.status = noReceipt && !terminal.has(observed.detail.action_state) ? 'retry_ready' : 'unknown';
    this.assign(view, observed);
    return null;
  }

  async recover(pending, view) {
    pending.status = 'reconciling';
    this.emit();
    try {
      const row = await this.#api.getAction(pending.target.action_id);
      if (this.#selection !== view) {
        pending.status = 'unknown';
        return null;
      }
      const observed = this.acceptDetail(view, row);
      if (!closeEnough(observed.detail, view.evidence)) {
        observed.evidence = null;
        observed.evidenceError = new ApiError('INVALID_RESPONSE');
      }
      return this.observedRecovery(pending, view, observed);
    } catch (error) {
      pending.status = 'unknown';
      this.assign(view, {stale: view.detail !== null, error: fault(error)});
      return null;
    }
  }

  async reconcileExecution() {
    if (!this.snapshot().can.reconcileExecution) return null;
    const view = this.#selection;
    this.#busy = true;
    this.assign(view, {error: null});
    try {
      return await this.recover(this.attempt(view), view);
    } finally {
      this.#busy = false;
      this.emit();
    }
  }

  async executionFailed(error, pending, view, retry) {
    if (error.uncertainty || !(error instanceof ApiError)) {
      pending.status = 'unknown';
      return this.#selection === view ? this.recover(pending, view) : null;
    }
    if (retry || error.code === 'DUPLICATE_KEY_CONFLICT') pending.status = 'conflict';
    else this.#attempts.delete(pending.identity);
    if (error.status === 409) await this.conflict(view, error);
    else this.assign(view, {error: fault(error)});
    return null;
  }

  async sendExecution(pending, view, retry) {
    pending.status = 'submitting';
    this.#busy = true;
    this.assign(view, {error: null, outcome: null});
    try {
      const result = await this.#api.execute(pending.target, pending.key);
      this.#attempts.delete(pending.identity);
      if (this.#selection !== view) return null;
      const outcome = result.receipt ? executionStatus('confirmed', result.receipt) : executionStatus('none');
      this.assign(view, {outcome});
      await this.load(view);
      return this.#selection === view ? result : null;
    } catch (error) {
      return await this.executionFailed(error, pending, view, retry);
    } finally {
      this.#busy = false;
      this.emit();
    }
  }

  async execute() {
    if (!this.snapshot().can.execute) return null;
    const view = this.#selection;
    const identity = attemptIdentity(view.identity, view.actionId);
    let key;
    try {
      key = this.#newKey();
    } catch {
      this.assign(view, {error: new ApiError('API_UNAVAILABLE')});
      return null;
    }
    const pending = {identity, key, target: view.target};
    this.#attempts.set(identity, pending);
    return this.sendExecution(pending, view, false);
  }

  async retryExecution() {
    if (!this.snapshot().can.retryExecution) return null;
    const view = this.#selection;
    return this.sendExecution(this.attempt(view), view, true);
  }

  subscribe(listener) {
    this.#listeners.add(listener);
    listener(this.snapshot());
    return () => this.#listeners.delete(listener);
  }
}

export function createWorkflow(api, {newKey = () => globalThis.crypto.randomUUID()} = {}) {
  const workflow = new ActionWorkflow(api, newKey);
  return Object.freeze({
    setIdentity: identity => workflow.setIdentity(identity),
    selectAction: id => workflow.selectAction(id),
    snapshot: () => workflow.snapshot(),
    acknowledgeRevision: () => workflow.acknowledgeRevision(),
    execute: () => workflow.execute(),
    reconcileExecution: () => workflow.reconcileExecution(),
    retryExecution: () => workflow.retryExecution(),
    verify: () => workflow.actionWrite('verify'),
    approve: () => workflow.actionWrite('approve'),
    cancel: () => workflow.actionWrite('cancel'),
    subscribe: listener => workflow.subscribe(listener),
  });
}
