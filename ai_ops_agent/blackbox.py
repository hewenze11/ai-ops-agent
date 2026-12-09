"""The black box: what this machine was doing right before it went quiet.

An agent can only report an outage *after* the fact, so the evidence must be
recorded before it happens and must survive the outage. Three rules shape this
module:

1. It never blocks or fails a heartbeat. Unreadable /proc, a locked database, a
   full disk -- each one degrades to "no samples this time", never to an
   exception that stops the agent from reporting anything at all.
2. It is bounded by construction. One small row every 15 s, oldest dropped past
   a fixed count: the useful evidence is the last minutes before the silence,
   not a month of history.
3. Sequence numbers never restart inside one spool. A gap in what the control
   plane received is therefore a fact about the network, not an ambiguity --
   which is the whole reason the sequence exists.
"""
import json
import sqlite3
import socket
import subprocess
import threading
import time
from pathlib import Path

SAMPLE_INTERVAL = 15.0
MAX_SAMPLES = 2400          # ten hours at 15 s
KEEP_SAMPLES = 1800         # prune in one pass so it is not a per-sample rewrite
MAX_EVENTS = 200
SEND_SAMPLES = 20           # per heartbeat: catches up in ~1 min after a 5 min gap

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, load1 REAL,
 mem_used_pct REAL, uptime_s REAL, activity TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, kind TEXT NOT NULL,
 detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def read_pressure(proc=Path('/proc')):
    """One sample of pressure. Pure read, returns None when /proc is unusable."""
    try:
        load1 = float((proc / 'loadavg').read_text().split()[0])
        uptime = float((proc / 'uptime').read_text().split()[0])
        info = {}
        for line in (proc / 'meminfo').read_text().splitlines():
            name, _, rest = line.partition(':')
            try:
                info[name] = int(rest.split()[0])
            except (IndexError, ValueError):
                continue
        total = info.get('MemTotal') or 0
        available = info.get('MemAvailable', info.get('MemFree', 0))
        used_pct = round(100.0 * (total - available) / total, 1) if total else None
    except (OSError, ValueError, IndexError):
        return None
    return {'load1': round(load1, 2), 'mem_used_pct': used_pct, 'uptime_s': round(uptime, 1)}


def boot_id(proc=Path('/proc')):
    try:
        return (proc / 'sys/kernel/random/boot_id').read_text().strip()
    except OSError:
        return None


def boot_time(proc=Path('/proc')):
    """Kernel boot time (epoch), or None where /proc/stat is not readable."""
    try:
        for line in (proc / 'stat').read_text().splitlines():
            if line.startswith('btime '):
                return float(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def kernel_tail(limit=40, timeout=5.0):
    """Last kernel messages, or None.

    dmesg is the first thing a human reads after a hard reboot (OOM, disk,
    hardware), so it is worth the attempt. It is also frequently unreadable from
    inside a container, which is not an error worth reporting loudly.
    """
    try:
        out = subprocess.run(['dmesg', '--ctime'], capture_output=True, timeout=timeout,
                             check=False)
    except (OSError, subprocess.SubprocessError):
        return None, 'dmesg unavailable'
    if out.returncode != 0:
        return None, 'dmesg denied'
    lines = out.stdout.decode('utf-8', 'replace').splitlines()[-limit:]
    text = '\n'.join(line[:300] for line in lines)
    return (text or None), None


class BlackBox:
    """Bounded, crash-surviving record of pressure samples and life-cycle events."""

    def __init__(self, folder, session_id, interval=SAMPLE_INTERVAL, clock=time.time,
                 proc=Path('/proc')):
        self.folder = Path(folder)
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.session_id = session_id
        self.interval = interval
        self._clock = clock
        self._proc = proc
        self._last_sample_at = 0.0
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.folder / 'blackbox.db', check_same_thread=False,
                                   timeout=5)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        if not self._meta('spool_id'):
            self._set_meta('spool_id', session_id.replace('-', '')[:16])

    # ---------------------------------------------------------------- lifecycle
    @property
    def spool_id(self):
        return self._meta('spool_id')

    def start(self):
        """Begin a session; record an unclean end of the previous one, if any.

        Two very different things look identical from the outside ("the agent
        stopped reporting"), so they are separated here: the process died while
        the kernel kept running (kill -9, OOM, crash), versus the machine itself
        went down (power, panic, hard reset). The boot id is the fact that tells
        them apart.
        """
        with self._lock:
            previous = self._meta_all()
            if previous.get('running') == '1':
                self._record_event_locked(self._crash_event(previous))
            self._set_meta('running', '1')
            self._set_meta('session_id', self.session_id)
            self._set_meta('boot_id', boot_id(self._proc) or '')
            self._set_meta('started_at', repr(self._clock()))

    def mark_clean(self):
        with self._lock:
            self._set_meta('running', '0')

    def _crash_event(self, previous):
        current = boot_id(self._proc)
        same_boot = bool(previous.get('boot_id')) and previous.get('boot_id') == current
        last = self._db.execute('SELECT * FROM samples ORDER BY seq DESC LIMIT 1').fetchone()
        tail, why = kernel_tail()
        detail = {
            'previous_session': previous.get('session_id'),
            'previous_started_at': _float(previous.get('started_at')),
            'last_sample_at': last['at'] if last else None,
            'last_sample': ({'load1': last['load1'], 'mem_used_pct': last['mem_used_pct'],
                             'uptime_s': last['uptime_s'], 'activity': last['activity']}
                            if last else None),
            'boot_id_changed': not same_boot,
            'previous_uptime_s': last['uptime_s'] if last else None,
            'boot_time': boot_time(self._proc),
            'hostname': socket.gethostname(),
            'kernel_tail': tail,
            'kernel_tail_note': why,
        }
        return ('agent_killed' if same_boot else 'host_restarted'), detail

    # ------------------------------------------------------------------ sampling
    def maybe_sample(self, activity='idle'):
        """Record at most one sample per interval. Never raises on a read error."""
        now = self._clock()
        with self._lock:
            if now - self._last_sample_at < self.interval:
                return None
            self._last_sample_at = now
            pressure = read_pressure(self._proc)
            if pressure is None:
                return None
            try:
                cur = self._db.execute(
                    'INSERT INTO samples(at,load1,mem_used_pct,uptime_s,activity) VALUES(?,?,?,?,?)',
                    (now, pressure['load1'], pressure['mem_used_pct'], pressure['uptime_s'],
                     activity[:120]))
                self._db.commit()
            except sqlite3.Error:
                return None
            self._prune_locked()
            return cur.lastrowid

    def record_event(self, kind, detail):
        with self._lock:
            return self._record_event_locked((kind, detail))

    def _record_event_locked(self, kind_detail):
        kind, detail = kind_detail
        cur = self._db.execute('INSERT INTO events(at,kind,detail) VALUES(?,?,?)',
                               (self._clock(), kind, json.dumps(detail, ensure_ascii=False)))
        self._db.execute('DELETE FROM events WHERE seq<=?', (cur.lastrowid - MAX_EVENTS,))
        self._db.commit()
        return cur.lastrowid

    # ---------------------------------------------------------------- transport
    def batch(self, controller):
        """Everything the control plane has not acknowledged yet, bounded.

        Sent on the heartbeat the agent was making anyway: no extra connection,
        no extra protocol, and after a long outage the backlog drains in order.
        """
        with self._lock:
            sample_acked = self._acked('sample')
            event_acked = self._acked('event')
            samples = [dict(r) for r in self._db.execute(
                'SELECT seq,at,load1,mem_used_pct,uptime_s,activity FROM samples '
                'WHERE seq>? ORDER BY seq LIMIT ?', (sample_acked, SEND_SAMPLES))]
            events = [dict(r) for r in self._db.execute(
                'SELECT seq,at,kind,detail FROM events WHERE seq>? ORDER BY seq LIMIT 5',
                (event_acked,))]
            if not samples and not events:
                return None
            pending = self._db.execute('SELECT COUNT(*) FROM samples WHERE seq>?',
                                       (sample_acked,)).fetchone()[0]
            for event in events:
                try:
                    event['detail'] = json.loads(event['detail'])
                except (TypeError, ValueError):
                    event['detail'] = {}
            return {'spool_id': self.spool_id, 'session_id': self.session_id,
                    'controller': controller, 'samples': samples, 'events': events,
                    'pending_samples': pending}

    def acknowledge(self, ack):
        """Advance the send cursor. Rows are kept, not deleted.

        Deleting acknowledged rows was tempting and wrong: the black box would
        then hold nothing on the very machine whose crash it is supposed to
        explain, and a crash right after a good sync would report "last sample:
        unknown". The table is bounded anyway, so the local record stays.
        """
        if not isinstance(ack, dict) or ack.get('spool_id') != self.spool_id:
            return
        with self._lock:
            sample = _int(ack.get('sample'))
            event = _int(ack.get('event'))
            if sample is not None and sample > self._acked('sample'):
                self._set_meta('acked_sample', str(sample))
            if event is not None and event > self._acked('event'):
                self._set_meta('acked_event', str(event))

    def unsent(self):
        """(samples, events) still waiting for an ack. For the local status line."""
        with self._lock:
            samples = self._db.execute('SELECT COUNT(*) FROM samples WHERE seq>?',
                                       (self._acked('sample'),)).fetchone()[0]
            events = self._db.execute('SELECT COUNT(*) FROM events WHERE seq>?',
                                      (self._acked('event'),)).fetchone()[0]
            return samples, events

    # ------------------------------------------------------------------- helpers
    def _prune_locked(self):
        high = self._db.execute('SELECT MAX(seq) FROM samples').fetchone()[0] or 0
        if high > MAX_SAMPLES:
            self._db.execute('DELETE FROM samples WHERE seq<=?', (high - KEEP_SAMPLES,))
            self._db.commit()

    def _meta(self, key):
        row = self._db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return row['value'] if row else None

    def _meta_all(self):
        return {r['key']: r['value'] for r in self._db.execute('SELECT key,value FROM meta')}

    def _set_meta(self, key, value):
        self._db.execute('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE '
                         'SET value=excluded.value', (key, value))
        self._db.commit()

    def _acked(self, kind):
        return _int(self._meta('acked_' + kind)) or 0

    def close(self):
        with self._lock:
            self._db.close()


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
