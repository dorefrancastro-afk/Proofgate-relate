"""Deterministic in-process wire fixture, with no outbound implementation."""

import json

from .anthropic import MODEL
from .runner import binding, starter_tools


class FixtureTransport:
    def __init__(self, purchase):
        self._purchase = purchase

    def __call__(self, path, _headers, body, _remaining_seconds):
        if path == '/v1/messages/count_tokens':
            return {'input_tokens': 256}
        if path != '/v1/messages':
            raise ValueError('Unexpected fixture route')
        messages = body['messages']
        turn = (len(messages) - 1) // 2
        if turn == 0:
            actions = starter_tools(self._purchase)
        elif turn == 1:
            actions = (('propose_purchase', self._purchase),)
        elif turn == 2:
            proposal = json.loads(messages[-1]['content'][0]['content'])
            actions = (('request_verification', binding(proposal)),)
        else:
            raise ValueError('Unexpected fixture generation')
        blocks = [{'type': 'tool_use', 'id': f'toolu_double_{turn}_{index}', 'name': name, 'input': arguments}
                  for index, (name, arguments) in enumerate(actions)]
        return {'type': 'message', 'role': 'assistant', 'model': MODEL, 'id': f'msg_double_{turn}',
                'stop_reason': 'tool_use', 'content': blocks,
                'usage': {'input_tokens': 256, 'output_tokens': 128}}
