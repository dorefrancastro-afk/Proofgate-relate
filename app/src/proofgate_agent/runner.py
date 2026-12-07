"""Apply the offline tool policy and keep provider doubles out of replay."""

from dataclasses import dataclass, field
import json
from math import isfinite
from time import monotonic as system_monotonic

from proofgate.commands import CommandRejected

from .budget import BudgetError
from .contracts import TOOL_NAMES, ToolContractError, parse_tool, provider_tool_schemas
from .provider import ModelTurn, ProviderAdapter, ProviderError, ToolCall, token_count


_READS = frozenset({'read_policy', 'read_quote', 'read_supplier'})
_PROPOSE = 'propose_purchase'
_VERIFY = 'request_verification'
_BINDING = ('action_id', 'action_revision', 'payload_hash')
_PHASES = (_READS, frozenset({_PROPOSE}), frozenset({_VERIFY}))
_PROMPT = ('Fixture ficticio de Taller Norte. Prepara OC102 en OPERACIONES con supplier-b y '
           'quote-OC102-base-v1. Usa lecturas exactas y propone una compra para verificación.')
_TIMEOUT_CODES = {'RUN_TIMEOUT', 'RUN_DEADLINE', 'PROVIDER_TIMEOUT'}


class RunError(ValueError):
    @property
    def code(self):
        return str(self)


def binding(proposal):
    return {name: proposal[name] for name in _BINDING}


def starter_tools(purchase):
    return (('read_policy', {'scope_id': purchase['scope_id']}),
            ('read_quote', {'quote_version_id': purchase['quote_version_id']}),
            ('read_supplier', {'supplier_id': purchase['supplier_id']}))


def report_base(mode, run_id, session_id, scope_id):
    return {'status': 'error', 'mode': mode, 'connected': False, 'inference_calls': 0,
            'run_id': run_id, 'session_id': session_id, 'scope_id': scope_id,
            'actual_billed_usd': '0.00', 'model_turns': 0, 'token_counts': 0,
            'tool_calls': 0, 'traces': [], 'proposal': None, 'decision': None}


@dataclass
class _Run:
    tools: object
    report: dict
    clock: object
    deadline: float
    plan: object
    started: bool = False

    @property
    def run_id(self):
        return self.report['run_id']

    def remaining(self):
        duration = self.deadline - self.clock()
        if not isfinite(duration) or duration <= 0:
            raise RunError('RUN_TIMEOUT')
        return duration

    def start(self):
        self.remaining()
        self.tools.begin(self.run_id, self.report['scope_id'], self.deadline)
        self.started = True

    def execute_tool(self, name, arguments):
        self.remaining()
        self.report['tool_calls'] += 1
        try:
            result = self.tools.invoke(self.run_id, name, arguments, self.deadline)
        except CommandRejected as error:
            self.report['traces'].append({'tool': name, 'outcome': 'ERROR', 'code': error.code})
            raise
        return self.record_result(name, result)

    def record_result(self, name, result):
        if name == _PROPOSE:
            self.report['proposal'] = dict(result)
            trace = binding(result)
        elif name == _VERIFY:
            self.report['decision'] = dict(result)
            trace = {'decision_id': result['decision_id'], 'decision_status': result['status']}
        else:
            trace = {key: result[key] for key in ('outcome', 'read_id', 'source_version_ids')}
        self.report['traces'].append({'tool': name, 'outcome': 'OK', **trace})
        if name in _READS and result['outcome'] != 'RETURNED':
            raise RunError('TOOL_EVIDENCE_UNAVAILABLE')
        return result

    def finish(self, code):
        if self.started:
            status = 'COMPLETED' if code is None else 'TIMED_OUT' if code in _TIMEOUT_CODES else 'FAILED'
            self.tools.finish(self.run_id, status, code)
        if code is None:
            self.report['status'] = 'passed'
        else:
            self.report['error'] = {'code': code}
        return self.report


def _validate_turn(run, calls, phase, seen):
    if type(calls) is not tuple:
        raise RunError('PROVIDER_RESPONSE_INVALID')
    if len(calls) + run.report['tool_calls'] > run.plan.max_tools:
        raise RunError('TOOL_LIMIT')
    if any(type(call) is not ToolCall or type(call.name) is not str
           or type(call.call_id) is not str or not 0 < len(call.call_id) <= 128 for call in calls):
        raise RunError('PROVIDER_RESPONSE_INVALID')
    names = {call.name for call in calls}
    if names - TOOL_NAMES:
        raise RunError('TOOL_FORBIDDEN')
    if names != _PHASES[phase] or len(calls) != len(names):
        raise RunError('RUN_INCOMPLETE' if not names else 'TOOL_PHASE_INVALID')
    identities = {call.call_id for call in calls}
    if len(identities) != len(calls) or identities & seen:
        raise RunError('DUPLICATE_TOOL_CALL')
    validated = [(call, parse_tool(call.name, call.arguments)) for call in calls]
    seen.update(identities)
    return validated


def _run_batch(run, accepted, messages):
    assistant, user = [], []
    for call, arguments in accepted:
        result = run.execute_tool(call.name, arguments)
        assistant.append({'type': 'tool_use', 'id': call.call_id, 'name': call.name,
                          'input': call.arguments})
        user.append({'type': 'tool_result', 'tool_use_id': call.call_id,
                     'content': json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False)})
    messages.extend(({'role': 'assistant', 'content': assistant}, {'role': 'user', 'content': user}))


def _error_usage(error):
    usage = error.acquired_usage
    if type(usage) is not tuple or len(usage) != 2:
        return None
    try:
        return token_count(usage[0]), token_count(usage[1])
    except ProviderError:
        return None


def _turn(run, adapter, budget, messages, schema):
    remaining = run.remaining()
    if run.report['model_turns'] >= run.plan.max_generations:
        raise RunError('GENERATION_LIMIT')
    run.report['token_counts'] += 1
    count = token_count(adapter.count_tokens(messages, schema, remaining_seconds=remaining))
    if count > run.plan.max_estimated_input:
        raise RunError('INPUT_TOKEN_LIMIT')
    run.remaining()
    budget.reserve_generation(run.run_id)
    remaining = run.remaining()
    run.report['model_turns'] += 1
    usage = None
    try:
        result = adapter.generate(messages, schema, remaining_seconds=remaining)
        if type(result) is not ModelTurn:
            raise ProviderError('PROVIDER_RESPONSE_INVALID')
        usage = (token_count(result.input_tokens), token_count(result.output_tokens))
    except ProviderError as error:
        usage = _error_usage(error)
        raise
    finally:
        input_tokens, output_tokens = (None, None) if usage is None else usage
        run.report['synthetic_token_usage'].append({'input_tokens': input_tokens, 'output_tokens': output_tokens})
    run.remaining()
    if result.input_tokens > run.plan.max_accounted_input or result.output_tokens > run.plan.max_output:
        raise RunError('ACCOUNTED_TOKEN_LIMIT')
    return result.tool_calls


def _run_steps(run, steps):
    code = None
    try:
        run.start()
        steps()
    except (BudgetError, CommandRejected, ProviderError, RunError, ToolContractError) as error:
        code = error.code
    except Exception:
        code = 'OFFLINE_RUNTIME_FAILED'
    try:
        return run.finish(code)
    except CommandRejected as error:
        run.report['error'] = {'code': error.code}
    except Exception:
        run.report['error'] = {'code': 'OFFLINE_FINALIZE_FAILED'}
    return run.report


def run_double(tools, adapter: ProviderAdapter, budget, plan, *, run_id, session_id, scope_id, monotonic=system_monotonic):
    report = report_base('offline-double', run_id, session_id, scope_id)
    report.update(provider='offline-double', synthetic_token_usage=[])
    if adapter.mode != 'double':
        report['error'] = {'code': 'CONNECTED_DISABLED'}
        return report
    run = _Run(tools, report, monotonic, monotonic() + plan.seconds, plan)
    budget.begin(run_id)
    messages = [{'role': 'user', 'content': _PROMPT}]
    schema = provider_tool_schemas()
    seen = set()

    def steps():
        for phase in range(len(_PHASES)):
            calls = _turn(run, adapter, budget, messages, schema)
            _run_batch(run, _validate_turn(run, calls, phase, seen), messages)
        run.remaining()

    outcome = _run_steps(run, steps)
    budget.finish(run_id)
    outcome['pilot_reservations'] = budget.snapshot()
    return outcome


def run_replay(tools, purchase, plan, *, run_id, session_id, scope_id, monotonic=system_monotonic):
    report = report_base('replay', run_id, session_id, scope_id)
    run = _Run(tools, report, monotonic, monotonic() + plan.seconds, plan)

    def steps():
        reads = starter_tools(purchase)
        if len(reads) + 2 > run.plan.max_tools:
            raise RunError('TOOL_LIMIT')
        for name, fields in reads:
            run.execute_tool(name, parse_tool(name, fields))
        proposed = run.execute_tool(_PROPOSE, parse_tool(_PROPOSE, purchase))
        run.execute_tool(_VERIFY, parse_tool(_VERIFY, binding(proposed)))
        run.remaining()

    return _run_steps(run, steps)
