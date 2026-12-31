"""Read-only channel, endpoint side (gate 2).

docs/readonly-and-authorization.md §39.2: the whitelist check and argv
validation must happen *here*, at the execve endpoint, independently of the
control plane. A compromised or buggy control plane must not be able to turn a
readonly task into an arbitrary exec.

Therefore this module does NOT trust ``program``/``args`` from the wire:
- program must be an exact member of the local absolute-path whitelist,
- every argv token is re-validated here,
- realpath is resolved immediately before execve and must not have escaped,
- no shell is ever involved (no ``sh -c``, no ``Popen(shell=True)``).

Output is redacted *before* it leaves this machine: the readonly path is the
one place where a whole file's contents travel upstream, so masking happens
here rather than relying on the control plane alone (§48).
"""
from __future__ import annotations

import os
import re
import subprocess

# Must stay in sync with ai_ops/readonly_tools.py; a mismatch only ever fails
# closed (the Agent refuses), never opens the surface wider.
WHITELIST = {
    'read_file': '/usr/bin/cat',
    'list_dir': '/usr/bin/ls',
    'file_stat': '/usr/bin/stat',
    'disk_usage': '/usr/bin/df',
    'memory_info': '/usr/bin/free',
    'host_load': '/usr/bin/head',
    'host_uptime': '/usr/bin/head',
    'disk_io_counters': '/usr/bin/head',
    'process_list': '/usr/bin/ps',
    'service_status': '/usr/bin/systemctl',
    'journal_logs': '/usr/bin/journalctl',
    'k8s_get': '/usr/bin/kubectl',
    'k8s_logs': '/usr/bin/kubectl',
    'k8s_events': '/usr/bin/kubectl',
    'k8s_rollout_status': '/usr/bin/kubectl',
    'k8s_rollout_history': '/usr/bin/kubectl',
    'listening_ports': '/usr/bin/ss',
    'network_info': '/usr/bin/ip',
    'systemd_overview': '/usr/bin/systemctl',
    'systemd_service_details': '/usr/bin/systemctl',
    'systemd_service_dependencies': '/usr/bin/systemctl',
    'package_version': '/usr/bin/dpkg-query',
}

HOST_SNAPSHOT_PATHS = {
    'host_load': '/proc/loadavg',
    'host_uptime': '/proc/uptime',
    'disk_io_counters': '/proc/diskstats',
}

DPKG_PACKAGE = r'[a-z0-9][a-z0-9+.-]{1,127}(?::[a-z0-9][a-z0-9-]{0,31})?'

SYSTEMD_SERVICE = r'[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,118}\.service'
SYSTEMD_SERVICE_FIELDS = {
    'systemd_service_details': 'Id,LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainCode,ExecMainStatus,NRestarts',
    'systemd_service_dependencies': 'Id,LoadState,Requires,Wants,Requisite,BindsTo,PartOf,After,Before',
}

JOURNAL_PRIORITIES = ('emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug')

FORBIDDEN_ARG_PREFIXES = (
    '-fprintf', '-fprint', '-fls', '--output', '--log-file', '--output-',
    '--exec', '-exec', '-execdir', '--compress-program', '--to-command',
)
SAFE_ARGV_TOKENS = frozenset({'--number', '--output=short-iso', 'wide'})
FORBIDDEN_ARG_TOKENS = frozenset({'-o', '--output'})
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}

MASK = '[REDACTED]'


class Rejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


_READONLY_TOOLS = frozenset(WHITELIST)

# --- second derivation of argv from params ---------------------------------
# The control plane sends both ``params`` (what the model asked for) and
# ``args`` (what the control plane expanded it to). Until now this module only
# checked ``args`` against the whitelist, which meant the two sides agreed by
# convention rather than by construction: a buggy or compromised control plane
# could send params the model never asked for, or args that do not follow from
# any params at all.
#
# Re-deriving here is the endpoint half of the same check ``connector_kinds``
# does on the control plane. It is deliberately a *separate copy* rather than a
# shared import: an endpoint that trusts code shipped by the thing it is
# checking is not checking anything (§39.2).
UNIT_RE = re.compile(r'^[A-Za-z0-9@._\\:-]{1,128}$')
PATH_RE = re.compile(r'^/[^\x00\n\r]{0,1023}$')
K8S_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:/-]{0,127}$')
K8S_DIAGNOSTICS = ('k8s_events', 'k8s_rollout_status', 'k8s_rollout_history')
_K8S_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_K8S_STATUS_COLUMNS = (
    '--output=custom-columns=NAME:.metadata.name,GENERATION:.metadata.generation,'
    'OBSERVED:.status.observedGeneration,PAUSED:.spec.paused,DESIRED:.spec.replicas,'
    'TOTAL:.status.replicas,UPDATED:.status.updatedReplicas,READY:.status.readyReplicas,'
    'AVAILABLE:.status.availableReplicas,PROGRESSING:.status.conditions[?(@.type=="Progressing")].status,'
    'PROGRESS_REASON:.status.conditions[?(@.type=="Progressing")].reason'
)


def _k8s_diagnostic_argv(tool, params):
    keys = {'namespace'} if tool == 'k8s_events' else {'namespace', 'name'}
    if set(params) != keys:
        raise Rejected('K8S_DIAGNOSTIC_PARAMS_INVALID')
    namespace = params['namespace']
    if not isinstance(namespace, str) or not re.fullmatch(_K8S_LABEL, namespace):
        raise Rejected('NAMESPACE_INVALID')
    flags = ['--namespace=' + namespace, '--request-timeout=10s']
    if tool == 'k8s_events':
        return ['get', 'events', *flags]
    name = params['name']
    if (not isinstance(name, str) or len(name) > 253
            or not re.fullmatch(_K8S_LABEL + r'(?:\.' + _K8S_LABEL + ')*', name)):
        raise Rejected('NAME_INVALID')
    target = 'deployment.apps/' + name
    if tool == 'k8s_rollout_status':
        return ['get', target, *flags, _K8S_STATUS_COLUMNS]
    return ['rollout', 'history', target, *flags]


def _norm_path(value):
    """Lexical normalisation, mirroring the control plane's rule."""
    if not isinstance(value, str) or not PATH_RE.match(value):
        raise Rejected('PATH_INVALID')
    parts = []
    for piece in value.split('/'):
        if piece in ('', '.'):
            continue
        if piece == '..':
            if not parts:
                raise Rejected('PATH_ESCAPES_ROOT')
            parts.pop()
        else:
            parts.append(piece)
    return '/' + '/'.join(parts)


def _int_param(value, low, high, code):
    if type(value) is not int or not low <= value <= high:
        raise Rejected(code)
    return value


def derive_argv(tool, params):
    """Rebuild the argv the control plane claims to have built, from params.

    Returns None when this build does not know how to derive for ``tool``; the
    caller then falls back to argv-only validation (fail-open on *this check
    only*, still whitelisted). Unknown tools never reach here.
    """
    if not isinstance(params, dict):
        raise Rejected('PARAMS_INVALID')
    if tool in K8S_DIAGNOSTICS:
        return _k8s_diagnostic_argv(tool, params)
    if tool == 'package_version':
        if (set(params) != {'package'} or not isinstance(params['package'], str)
                or not re.fullmatch(DPKG_PACKAGE, params['package'])):
            raise Rejected('DPKG_PACKAGE_INVALID')
        return ['--show', r'--showformat=${binary:Package}\t${db:Status-Status}\t${Version}\n',
                '--', params['package']]
    if tool in SYSTEMD_SERVICE_FIELDS:
        if (set(params) != {'unit'} or not isinstance(params['unit'], str)
                or not re.fullmatch(SYSTEMD_SERVICE, params['unit'])):
            raise Rejected('SYSTEMD_SERVICE_UNIT_INVALID')
        return ['--no-pager', '--all', '--property=' + SYSTEMD_SERVICE_FIELDS[tool],
                'show', '--', params['unit']]
    if tool in HOST_SNAPSHOT_PATHS:
        if params:
            raise Rejected('HOST_SNAPSHOT_PARAMS')
        return ['-c', '65537', '--', HOST_SNAPSHOT_PATHS[tool]]
    if tool == 'read_file':
        return ['--number', '--', _norm_path(params.get('path') or '')]
    if tool == 'list_dir':
        long_form = bool(params.get('long'))
        return (['-la', '--'] if long_form else ['-a', '--']) + [_norm_path(params.get('path') or '/')]
    if tool == 'file_stat':
        return ['--', _norm_path(params.get('path') or '')]
    if tool == 'disk_usage':
        # df does not take '--'; the normalised path never starts with '-'.
        return ['-h', _norm_path(params.get('path') or '/')]
    if tool == 'memory_info':
        return ['-m']
    if tool == 'process_list':
        return ['-eo', 'pid,ppid,user,pcpu,pmem,etime,args']
    if tool == 'service_status':
        unit = str(params.get('unit') or '')
        if not UNIT_RE.match(unit):
            raise Rejected('UNIT_INVALID')
        return ['--no-pager', '--full', 'status', unit]
    if tool == 'journal_logs':
        lines = _int_param(params.get('lines', 200), 1, 2000, 'LINES_INVALID')
        argv = ['--no-pager', '-n', str(lines)]
        unit = params.get('unit')
        if unit is not None:
            if not UNIT_RE.match(str(unit)):
                raise Rejected('UNIT_INVALID')
            argv += ['-u', str(unit)]
        priority = params.get('priority')
        if priority is not None:
            if str(priority) not in JOURNAL_PRIORITIES:
                raise Rejected('PRIORITY_INVALID')
            argv += ['-p', str(priority)]
        since = params.get('since_minutes')
        if since is not None:
            since = _int_param(since, 1, 10080, 'SINCE_INVALID')
            argv += ['--since', '%d minutes ago' % since]
        return argv + ['--output=short-iso']
    if tool == 'k8s_get':
        namespace = str(params.get('namespace') or 'default')
        if not K8S_NAME_RE.match(namespace):
            raise Rejected('NAMESPACE_INVALID')
        kind = str(params.get('kind') or '')
        if not K8S_NAME_RE.match(kind):
            raise Rejected('KIND_INVALID')
        argv = ['get', kind, '-n', namespace, '-o', 'wide']
        name = params.get('name')
        if name is not None:
            if not K8S_NAME_RE.match(str(name)):
                raise Rejected('NAME_INVALID')
            argv.insert(2, str(name))
        return argv
    if tool == 'k8s_logs':
        name = params.get('name')
        if name is None or not K8S_NAME_RE.match(str(name)):
            raise Rejected('NAME_INVALID')
        namespace = str(params.get('namespace') or 'default')
        if not K8S_NAME_RE.match(namespace):
            raise Rejected('NAMESPACE_INVALID')
        lines = _int_param(params.get('lines', 200), 1, 2000, 'LINES_INVALID')
        return ['logs', str(name), '-n', namespace, '--tail', str(lines)]
    if tool == 'listening_ports':
        return ['-lntup']
    if tool == 'network_info':
        shapes = {
            'addresses': ['-br', 'addr'],
            'routes': ['route', 'show'],
            'links': ['-br', 'link'],
            'neighbors': ['neigh', 'show'],
        }
        what = str(params.get('what') or '')
        if what not in shapes:
            raise Rejected('NETWORK_KIND_INVALID')
        return shapes[what]
    if tool == 'systemd_overview':
        shapes = {
            'failed': ['--failed', '--no-pager', '--plain'],
            'timers': ['list-timers', '--all', '--no-pager', '--plain'],
            'services': ['list-units', '--type=service', '--no-pager', '--plain'],
        }
        kind = str(params.get('kind') or '')
        if kind not in shapes:
            raise Rejected('SYSTEMD_KIND_INVALID')
        return shapes[kind]
    return None


def _real(path):
    try:
        return os.path.realpath(path, strict=True)
    except (OSError, ValueError):
        raise Rejected('PATH_NOT_READABLE')


def validate(task):
    """Re-validate a readonly task and return (program, argv) for execve."""
    tool = task.get('tool')
    program = task.get('program')
    args = task.get('args')
    if tool not in _READONLY_TOOLS:
        raise Rejected('TOOL_UNKNOWN')
    # The wire program must be exactly the whitelisted path for this tool, not
    # merely "something that exists": that closes the "point PROGRAMS at your
    # own binary" gap without needing a separate allowlist file.
    if program != WHITELIST[tool]:
        raise Rejected('PROGRAM_NOT_WHITELISTED')
    try:
        st = os.stat(program)
    except OSError:
        raise Rejected('PROGRAM_MISSING')
    if not os.access(program, os.X_OK):
        raise Rejected('PROGRAM_NOT_EXECUTABLE')
    if st.st_mode & 0o6000:
        raise Rejected('PROGRAM_SETID')  # never exec a setuid/setgid helper
    # Cross-check: if the task carries params, the argv must be exactly what
    # those params produce. This is what makes the two sides agree by
    # construction instead of by convention. A control plane that sends args
    # unrelated to the params the model chose fails here.
    if (tool in HOST_SNAPSHOT_PATHS or tool in SYSTEMD_SERVICE_FIELDS
            or tool in K8S_DIAGNOSTICS or tool == 'package_version' or task.get('params') is not None):
        derived = derive_argv(tool, task.get('params'))
        if derived is not None and derived != args:
            raise Rejected('ARGV_NOT_DERIVED_FROM_PARAMS')
    if not isinstance(args, list) or not 1 <= len(args) <= 64:
        raise Rejected('ARGV_INVALID')
    for arg in args:
        if not isinstance(arg, str) or not arg or '\x00' in arg or '\n' in arg:
            raise Rejected('ARGV_INVALID')
        low = arg.lower()
        if arg in SAFE_ARGV_TOKENS or (tool == 'k8s_rollout_status' and arg == _K8S_STATUS_COLUMNS):
            continue
        if arg in FORBIDDEN_ARG_TOKENS:
            raise Rejected('ARGV_INVALID')
        if any(low.startswith(prefix) for prefix in FORBIDDEN_ARG_PREFIXES):
            raise Rejected('ARGV_INVALID')
    if tool == 'read_file':
        # Legacy tasks without params must still target exactly one absolute path.
        if args[:-1] not in (['--number', '--'], ['--']) or not PATH_RE.fullmatch(args[-1]):
            raise Rejected('ARGV_INVALID')
    # Every absolute-path token must resolve to itself. This is the TOCTOU
    # mitigation from §39.4: a symlink swapped between check and exec either
    # fails here or, at worst, points at a path we also allow (sudoers + the
    # read-only account are the second line of defence).
    for arg in args:
        if arg.startswith('/'):
            if _real(arg) != arg:
                # /etc/nginx/nginx.conf -> /etc/nginx/nginx.conf is fine; a
                # symlink is not, because the audit record must name the file
                # that was actually read.
                raise Rejected('PATH_SYMLINKED')
    return program, list(args)


_VALUE_GROUP = re.compile(r'(?:[=:]\s*)(["\']?)([^\s,;"\'#]{4,})\1')


def _discovered_values(text):
    """Pull the actual secret value out of a matched line.

    The store keys on the value, so the value is what we need — but only ever
    the part after the ``=``/``:``, never the whole line (which would store the
    variable name as part of the secret, and then fail to match it later).
    """
    found = []
    for pattern, _replacement in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            inner = _VALUE_GROUP.search(match.group(0))
            value = inner.group(2) if inner else match.group(0)
            if 4 <= len(value) <= 4096:
                found.append(value)
    return found


_SECRET_PATTERNS = [
    (re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', re.S), MASK),
    (re.compile(r'(?i)(authorization\s*:\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=-]{8,}'), r'\1' + MASK),
    (re.compile(r'([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s:@]+)(@)'), r'\1' + MASK + r'\3'),
    (re.compile(r'(?i)(["\']?[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]*["\']?\s*[=:]\s*)("[^"]*"|\'[^\']*\'|[^\s,;"\']+)'), r'\1' + MASK),
    (re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})'), MASK),
]


def redact(text, literals=()):
    """Mask secret-shaped text and known credential literals.

    ``literals`` are exact strings the Agent holds locally (its own credential
    store); the control plane never sees them (§47).
    """
    if not text:
        return text
    for literal in literals or ():
        if literal and len(literal) >= 4:
            text = text.replace(literal, MASK)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def execute(task, allowed_users, cancel_event=None, credentials=None, allow_root_readonly=False):
    """Run one readonly task. Returns a result dict shaped like execute()."""
    claim_id = task.get('claim_id')
    run_as = task.get('run_as')
    if run_as not in (task.get('execution_users') or []) or run_as not in allowed_users:
        return _failed(claim_id, 'USER_NOT_ALLOWED')
    try:
        import pwd
        account = pwd.getpwnam(run_as)
    except (ImportError, KeyError):
        return _failed(claim_id, 'USER_NOT_FOUND')
    # Gate 2's kernel-level floor (§7): the read channel must not run as root.
    # Root can read /etc/shadow and every private key, so a masking regex is the
    # only thing standing between "read a log" and "read the host's secrets".
    # A machine that genuinely needs root reads must say so explicitly, and it
    # then knows it has no floor under the software layer.
    allow_root = allow_root_readonly is True
    if account.pw_uid == 0 and not allow_root:
        return _failed(claim_id, 'READONLY_USER_ROOT')
    try:
        program, argv = validate(task)
    except Rejected as error:
        return _failed(claim_id, 'READONLY_REJECTED:' + error.code)
    timeout = task.get('timeout_seconds', 60)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        return _failed(claim_id, 'INVALID_TIMEOUT')
    if cancel_event is not None and cancel_event.is_set():
        return {'claim_id': claim_id, 'status': 'cancelled', 'exit_code': None,
                'stdout': '', 'stderr': '', 'error_code': 'CANCELLED_BEFORE_EXECUTION'}

    env = dict(ENV, HOME=account.pw_dir, USER=run_as, LOGNAME=run_as)
    euid = os.geteuid()
    if euid not in (0, account.pw_uid):
        return _failed(claim_id, 'CANNOT_SWITCH_USER')
    identity = {}
    if euid == 0:
        identity = {'user': account.pw_uid, 'group': account.pw_gid,
                    'extra_groups': os.getgrouplist(run_as, account.pw_gid), 'umask': 0o077}
    if (task.get('stream_policy') == 'masked-lines-v1' and task.get('tool') == 'read_file'
            and isinstance(task.get('params'), dict) and 'view' in task['params']):
        from . import file_view
        return file_view.execute(task, [program] + argv, env, identity, timeout,
                                 cancel_event, credentials, redact, _failed)
    try:
        # argv list, no shell: nothing here can be re-parsed as a command.
        proc = subprocess.run([program] + argv, cwd='/', env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, start_new_session=True, **identity)
    except subprocess.TimeoutExpired:
        return _failed(claim_id, 'READONLY_TIMEOUT', status='failed')
    except PermissionError:
        return _failed(claim_id, 'CANNOT_SWITCH_USER')
    except OSError as error:
        return _failed(claim_id, 'READONLY_EXEC_FAILED:' + type(error).__name__)
    limit = 65536
    out = proc.stdout[:limit].decode('utf-8', 'replace')
    err = proc.stderr[:limit].decode('utf-8', 'replace')
    truncated = len(proc.stdout) > limit or len(proc.stderr) > limit
    # Discovery happens BEFORE masking, because masking destroys the value
    # (§42). The source comes from the task's own argv, so the handle records
    # the file that was actually read, not one the model named.
    discovered = []
    if credentials is not None:
        try:
            source = next((a for a in argv if a.startswith('/')), '')
            for value in _discovered_values(out) + _discovered_values(err):
                handle = credentials.register(value, source=source)
                if handle not in discovered:
                    discovered.append(handle)
        except Exception:
            # Discovery is an inventory feature; it must never break a read.
            discovered = []
    # Exact-match masking of known credential values first (§42.1 item 2): a
    # pattern can miss a value that is shaped like nothing in particular, but a
    # value we already hold cannot be missed. The literals never leave this host
    # — the control plane only ever sends handles (§47).
    literals = list(credentials.literals()) if credentials is not None else []
    literals.extend(task.get('_credential_literals') or [])
    return {'claim_id': claim_id, 'status': 'succeeded' if proc.returncode == 0 else 'failed',
            'exit_code': proc.returncode,
            # Readonly output is masked at the source: it is a whole file body.
            'stdout': redact(out, literals), 'stderr': redact(err, literals),
            'error_code': None if proc.returncode == 0 else 'READONLY_EXIT_' + str(proc.returncode),
            'output_truncated': truncated,
            # Handles only. The model sees ``cred-xxxx`` and a name; it never
            # sees the value, which is what makes this channel safe.
            'credentials': discovered}


def _failed(claim_id, code, status='failed'):
    return {'claim_id': claim_id, 'status': status, 'exit_code': None,
            'stdout': '', 'stderr': '', 'error_code': code, 'output_truncated': False}
