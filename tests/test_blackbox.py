"""The black box must be boring: bounded, ordered, and never the reason a
heartbeat fails."""
import json

import pytest

from ai_ops_agent.blackbox import BlackBox, MAX_SAMPLES, read_pressure


def fake_proc(tmp_path, load1=0.5, uptime=1000.0, mem_used=3, mem_total=10, boot='boot-a',
              btime=1700000000):
    proc = tmp_path / 'proc'
    (proc / 'sys/kernel/random').mkdir(parents=True, exist_ok=True)
    (proc / 'loadavg').write_text(f'{load1} 0.4 0.3 1/100 1234\n')
    (proc / 'uptime').write_text(f'{uptime} 500.0\n')
    (proc / 'meminfo').write_text(
        f'MemTotal: {mem_total * 1024} kB\nMemFree: 1024 kB\nMemAvailable: {(mem_total - mem_used) * 1024} kB\n')
    (proc / 'sys/kernel/random/boot_id').write_text(boot + '\n')
    (proc / 'stat').write_text(f'cpu 1 2 3\nbtime {btime}\n')
    return proc


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def test_pressure_reading_turns_meminfo_into_a_percentage(tmp_path):
    sample = read_pressure(fake_proc(tmp_path, load1=7.25, mem_used=7, mem_total=10))
    assert sample == {'load1': 7.25, 'mem_used_pct': 70.0, 'uptime_s': 1000.0}


def test_unreadable_proc_is_none_not_an_exception(tmp_path):
    assert read_pressure(tmp_path / 'missing') is None


def test_one_sample_per_interval_not_one_per_heartbeat(tmp_path):
    clock = Clock()
    box = BlackBox(tmp_path / 'bb', 'session-1', interval=15, clock=clock, proc=fake_proc(tmp_path))
    assert box.maybe_sample('idle') is not None
    clock.now += 3   # a heartbeat three seconds later records nothing new
    assert box.maybe_sample('idle') is None
    clock.now += 13
    assert box.maybe_sample('root:abc') is not None


def test_history_is_bounded_by_dropping_the_oldest(tmp_path, monkeypatch):
    from ai_ops_agent import blackbox as module
    monkeypatch.setattr(module, 'MAX_SAMPLES', 40)
    monkeypatch.setattr(module, 'KEEP_SAMPLES', 30)
    clock = Clock()
    box = BlackBox(tmp_path / 'bb', 'session-1', interval=1, clock=clock, proc=fake_proc(tmp_path))
    for _ in range(50):
        clock.now += 1
        box.maybe_sample('idle')
    rows = box._db.execute('SELECT COUNT(*), MIN(seq), MAX(seq) FROM samples').fetchone()
    assert rows[0] <= 40
    # Dropping the oldest must not renumber: the newest sequence is still the
    # newest, so a gap on the wire remains attributable to the wire.
    assert rows[2] == 50


def test_batch_drains_in_order_and_stops_after_ack(tmp_path):
    clock = Clock()
    box = BlackBox(tmp_path / 'bb', 'session-1', interval=1, clock=clock, proc=fake_proc(tmp_path))
    for _ in range(3):
        clock.now += 1
        box.maybe_sample('idle')
    batch = box.batch('main')
    assert [s['seq'] for s in batch['samples']] == [1, 2, 3]
    assert batch['spool_id'] == box.spool_id
    box.acknowledge({'spool_id': box.spool_id, 'sample': 2, 'event': 0})
    second = box.batch('main')
    assert [s['seq'] for s in second['samples']] == [3]
    assert second['pending_samples'] == 1
    box.acknowledge({'spool_id': box.spool_id, 'sample': 3, 'event': 5})
    assert box.batch('main') is None
    # The rows stay behind the cursor: that is the local black box, not a queue.
    assert box.unsent() == (0, 0)


def test_acknowledged_evidence_stays_on_disk_for_the_next_crash(tmp_path):
    """A crash right after a good sync must still say what the host was doing:
    the local record is the only one that survives the machine going down."""
    proc = fake_proc(tmp_path)
    first = BlackBox(tmp_path / 'bb', 'session-1', interval=1, clock=Clock(), proc=proc)
    first.start()
    first.maybe_sample('root:build')
    first.acknowledge({'spool_id': first.spool_id, 'sample': 1, 'event': 0})
    assert first.unsent() == (0, 0)
    first.close()

    second = BlackBox(tmp_path / 'bb', 'session-2', interval=1, clock=Clock(2000.0), proc=proc)
    second.start()
    detail = second.batch('main')['events'][0]['detail']
    assert detail['last_sample']['activity'] == 'root:build'


def test_ack_from_another_spool_is_ignored(tmp_path):
    box = BlackBox(tmp_path / 'bb', 'session-1', interval=1, clock=Clock(), proc=fake_proc(tmp_path))
    box.maybe_sample('idle')
    box.acknowledge({'spool_id': 'someone-else', 'sample': 99, 'event': 99})
    assert box.batch('main')['samples'][0]['seq'] == 1


def test_clean_stop_is_not_reported_as_a_crash(tmp_path):
    proc = fake_proc(tmp_path)
    first = BlackBox(tmp_path / 'bb', 'session-1', clock=Clock(), proc=proc)
    first.start()
    first.mark_clean()
    first.close()
    second = BlackBox(tmp_path / 'bb', 'session-2', clock=Clock(), proc=proc)
    second.start()
    batch = second.batch('main')
    assert batch is None or batch['events'] == []


def test_killed_process_is_reported_with_the_last_sample(tmp_path):
    proc = fake_proc(tmp_path, boot='boot-a')
    clock = Clock()
    first = BlackBox(tmp_path / 'bb', 'session-1', clock=clock, proc=proc)
    first.start()
    first.maybe_sample('root:build')
    first.close()          # no mark_clean(): stands in for kill -9

    second = BlackBox(tmp_path / 'bb', 'session-2', clock=clock, proc=proc)
    second.start()
    event = second.batch('main')['events'][0]
    assert event['kind'] == 'agent_killed'
    assert event['detail']['boot_id_changed'] is False
    assert event['detail']['last_sample']['activity'] == 'root:build'
    assert event['detail']['previous_session'] == 'session-1'


def test_machine_reboot_is_distinguished_from_a_killed_process(tmp_path):
    first = BlackBox(tmp_path / 'bb', 'session-1', clock=Clock(), proc=fake_proc(tmp_path, boot='boot-a'))
    first.start()
    first.close()

    second = BlackBox(tmp_path / 'bb', 'session-2', clock=Clock(),
                      proc=fake_proc(tmp_path, boot='boot-b'))
    second.start()
    event = second.batch('main')['events'][0]
    assert event['kind'] == 'host_restarted'
    assert event['detail']['boot_id_changed'] is True


def test_sequence_continues_across_sessions(tmp_path):
    proc = fake_proc(tmp_path)
    first = BlackBox(tmp_path / 'bb', 'session-1', interval=1, clock=Clock(), proc=proc)
    first.start()
    first.maybe_sample('idle')
    first.mark_clean()
    first.close()
    second = BlackBox(tmp_path / 'bb', 'session-2', interval=1, clock=Clock(2000.0), proc=proc)
    second.start()
    second.maybe_sample('idle')
    assert [s['seq'] for s in second.batch('main')['samples']] == [1, 2]


def test_event_detail_survives_the_json_round_trip(tmp_path):
    box = BlackBox(tmp_path / 'bb', 'session-1', clock=Clock(), proc=fake_proc(tmp_path))
    box.start()
    box.record_event('host_restarted', {'kernel_tail': 'Oops: 0000 [#1] SMP', 'hostname': 'db-01'})
    event = box.batch('main')['events'][0]
    assert event['detail'] == {'kernel_tail': 'Oops: 0000 [#1] SMP', 'hostname': 'db-01'}
