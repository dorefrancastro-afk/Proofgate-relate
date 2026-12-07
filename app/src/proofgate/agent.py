"""ProofGate's offline, verify-only CLI for the fictional PG-17 agent."""

from argparse import ArgumentParser
from contextlib import nullcontext
import json
import os
from pathlib import Path
from uuid import uuid4

from proofgate.cli import _write_report
from proofgate.commands import CommandRejected
from proofgate.replay_runtime import ReplayFailure, ReplayRuntime, create_session, replay_directory
from proofgate.replay_seed import load_fixture, seed_replay
from proofgate_agent.anthropic import AnthropicAdapter
from proofgate_agent.budget import BudgetError, open_budget
from proofgate_agent.fixture_transport import FixtureTransport
from proofgate_agent.native import NativeAgentCoordinator, NativeAgentTools
from proofgate_agent.plan import load_plan
from proofgate_agent.runner import RunError, run_double, run_replay
from proofgate_agent.saved import PURCHASE_FIELDS, recover_purchase, report_folder


_SCENARIO = 'policy-change'
_SCOPE = 'OPERACIONES'


def _parse(argv):
    parser = ArgumentParser(prog='proofgate.agent', description='Verificación ficticia y local de PG-17.')
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--mode', choices=('replay', 'offline-double', 'connected'), default='replay')
    parser.add_argument('--replay-from', metavar='RUN_ID')
    return parser.parse_args(argv)


def _public_error(requested_mode, code):
    return {'status': 'error', 'mode': None, 'requested_mode': requested_mode, 'connected': False,
            'inference_calls': 0, 'actual_billed_usd': '0.00', 'error': {'code': code}}


def _fixture_payload(bundle):
    (order,) = [row['payload'] for row in bundle.scenario(_SCENARIO)['proposals']
                if row['payload']['order_id'] == 'OC102']
    return {field: order[field] for field in PURCHASE_FIELDS}


def _drive(tools, plan, mode, budget, purchase, context):
    if mode == 'replay':
        return run_replay(tools, purchase, plan, **context)
    return run_double(tools, AnthropicAdapter(FixtureTransport(purchase)), budget, plan, **context)


def _save_result(root, result, session, source_run):
    folder = report_folder(root)
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / f"{result['run_id']}.json"
    result.update(store_path=session.store_path.name, durability=session.durability,
                  report_path=path.relative_to(root).as_posix(), process_id=os.getpid())
    if source_run:
        result['replayed_run_id'] = source_run
    _write_report(path, result)
    return result


def _run_session(root, args, bundle, plan, budget, purchase):
    if budget is not None:
        budget.require_capacity()
    _, session = create_session(root)
    runtime = ReplayRuntime(root, session.session_id, bundle)
    seed_replay(runtime, bundle, _SCENARIO)
    context = {'run_id': uuid4().hex, 'session_id': session.session_id, 'scope_id': _SCOPE}
    with runtime.worker(NativeAgentCoordinator, allowed_scopes=(_SCOPE,)) as coordinator:
        tools = NativeAgentTools(coordinator, session.session_id, mode=args.mode)
        result = _drive(tools, plan, args.mode, budget, purchase, context)
    return _save_result(root, result, session, args.replay_from)


def _session(root, args):
    bundle, plan = load_fixture(), load_plan()
    purchase = (recover_purchase(root, args.replay_from, _SCOPE)
                if args.replay_from else _fixture_payload(bundle))
    lease = open_budget(root, plan) if args.mode == 'offline-double' else nullcontext()
    with lease as budget:
        return _run_session(root, args, bundle, plan, budget, purchase)


def _dispatch(args):
    if args.mode == 'connected':
        return _public_error(args.mode, 'CONNECTED_DISABLED')
    if args.replay_from and args.mode != 'replay':
        return _public_error(args.mode, 'INVALID_MODE_OPTIONS')
    try:
        with replay_directory(args.data_dir, create=True) as root:
            return _session(root, args)
    except (BudgetError, CommandRejected, ReplayFailure, RunError) as error:
        return _public_error(args.mode, error.code)
    except Exception:
        return _public_error(args.mode, 'OFFLINE_RUNTIME_FAILED')


def main(argv=None):
    result = _dispatch(_parse(argv))
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return int(result['status'] != 'passed')


if __name__ == '__main__':
    raise SystemExit(main())
