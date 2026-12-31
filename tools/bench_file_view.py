"""Linux native Agent benchmark; use an isolated writable work directory.

Run as root from the repo root with PYTHONPATH=. and an empty fixture directory:
python3 -m tools.bench_file_view /absolute/fixture-dir --phase prepare
python3 -m tools.bench_file_view /absolute/fixture-dir --phase full
python3 -m tools.bench_file_view /absolute/fixture-dir --phase cancel
Use --dense with a separately prepared fixture to exercise redaction on every line.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import threading
import time

from ai_ops_agent import readonly
from ai_ops_agent.agent import dispatch

MIB = 1024**2
RECORDS_PER_BLOCK = 4096
RECORD_BYTES = 256
SECRET_FIXTURE = 'fixture-only-opaque-value'


def fixture(path, blocks, dense):
    def row(text):
        return text.encode('utf-8').ljust(RECORD_BYTES - 1, b'.') + b'\n'

    regular = row('INFO 服务正常 component=app latency_ms=19 ' +
                  (f'password={SECRET_FIXTURE} ' if dense else ''))
    matched = row(f'WARN GB_BENCH_HIT password={SECRET_FIXTURE} end ')
    block = regular * (RECORDS_PER_BLOCK - 1) + matched
    assert len(block) == MIB
    with path.open('xb') as f:
        for _ in range(blocks):
            f.write(block)
    path.chmod(0o644)


def run(path, phase, blocks, user):
    assert path.stat().st_size == blocks * MIB
    params = {'path': str(path), 'view': {'contains': 'GB_BENCH_HIT', 'tail': True, 'limit': 3}}
    task = dict(kind='readonly', tool='read_file', program='/usr/bin/cat',
                args=readonly.derive_argv('read_file', params), params=params, run_as=user,
                execution_users=[user], stream_policy='masked-lines-v1', timeout_seconds=300)
    cancelled_at = []
    event = threading.Event()

    def cancel():
        cancelled_at.append(time.monotonic())
        event.set()

    timer = threading.Timer(0.5, cancel) if phase == 'cancel' else None
    baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    start = time.monotonic()
    if timer:
        timer.start()
    try:
        result = dispatch(task, [user], cancel_event=event)
        end = time.monotonic()
    finally:
        if timer:
            timer.cancel()
            timer.join()
    print(json.dumps({'phase': phase, 'status': result['status'], 'error': result['error_code'],
          'input_mib': blocks, 'wall_s': round(end - start, 3),
          'mib_per_s': round(blocks / (end - start), 2) if phase == 'full' else None,
          'agent_peak_rss_mib': round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2),
          'baseline_agent_peak_rss_mib': round(baseline / 1024, 2),
          'children_peak_rss_mib': round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 2),
          'cancel_return_ms': round((end - cancelled_at[0]) * 1000, 2) if cancelled_at else None,
          'result_bytes': len(json.dumps(result).encode()), 'view': result.get('stream_view')}), flush=True)
    if phase == 'full':
        assert result['status'] == 'succeeded'
        assert result['stream_view'] == {'matches': blocks, 'returned': min(3, blocks),
                                         'offset': max(0, blocks - 3), 'more': False}
        lines = result['stdout'].splitlines()
        assert len(lines) == min(3, blocks)
        for i, line in enumerate(lines, blocks - len(lines) + 1):
            number, content = line.split('\t', 1)
            assert int(number) == i * RECORDS_PER_BLOCK
            assert 'GB_BENCH_HIT password=[REDACTED]' in content and SECRET_FIXTURE not in content
    else:
        assert cancelled_at and result['status'] == 'cancelled'
        assert result['error_code'] == 'CANCELLED_BY_OPERATOR'
        assert not result['stdout'] and not result['stderr'] and 'stream_view' not in result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workdir', type=Path)
    parser.add_argument('--phase', choices=['prepare', 'full', 'cancel'], required=True)
    parser.add_argument('--blocks', type=int, default=1024, help='fixture size in MiB')
    parser.add_argument('--dense', action='store_true')
    parser.add_argument('--user', default='nobody')
    args = parser.parse_args()
    if not 1 <= args.blocks <= 1900:
        parser.error('blocks must be between 1 and 1900 (leave room for cat line numbers)')
    path = args.workdir.resolve(strict=True) / ('dense.log' if args.dense else 'sparse.log')
    if args.phase == 'prepare':
        fixture(path, args.blocks, args.dense)
    else:
        run(path, args.phase, args.blocks, args.user)


if __name__ == '__main__':
    main()
