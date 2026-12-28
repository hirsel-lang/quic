#!/usr/bin/env python3
"""Law Q5 `interop_runner_cases` (docs/spec/quic.md): the QUIC Interop Runner's cases
against quinn, quiche and msquic in both roles, and ngtcp2's client and neqo's server for the
migration case.
CELLS says which peer runs which case, and why.

`run` builds the image from that context and runs the runner (a clone outside the repo at
RUNNER_COMMIT) on this host against one peer, with Hirsel in each requested role. Each
run writes `<peer>-<role>.json`. Every requested pair must report each requested case
once, with at least one success and no failures. Summary checks the full matrix.
The runner needs Docker and tshark >= 4.5 (the workflow installs them).

Two kinds of failed cell are reported under their own name and do not fail the run, but only
when that cell's captures prove them (`capture.py`). Both are counted and shown as warnings, and
the JSON keeps the runner's own result in `runner_result`.
- `peer_fault`: a handshake that quinn's server left unanswered, a `rebind-port` in which its
  only path check was lost, or a `rebind-port` or `rebind-addr` in which msquic's server lost
  its only path check. All three are described below.
- `not_tested`: a `rebind-port` or `rebind-addr` whose first rebind came before the handshake
  was confirmed, where RFC 9000 §9 relies on a stable address. The simulator rebinds 1 s after
  it starts, however late the client is. The cell runs again, at most twice, and the first run
  whose rebind came later is its result.

The oracle is the runner's own checks on its pcaps and downloaded files. Cases a peer
cannot decrypt without a key log come back `unsupported` from the runner; Hirsel never
exports keys (TLS-8), so those cells rest on the peer's SSLKEYLOGFILE. Cases
run_endpoint.sh declines (exit 127) are `unsupported` too. msquic's server logs its keys only
when asked. We ask for a file the runner does not look for, so those cells stay `unsupported`
and only `capture.py` reads the keys.

Seven peer faults fail a cell when the simulator drops the wrong packets. Apart from the three
above they still count as failures, because nothing here proves them from the saved traces.
- msquic server, `rebind-port` and `rebind-addr`: if its PATH_CHALLENGE to the new address is
  lost, it never sends that address another. It leaves `PathId` unset in its sent-packet records, so loss
  recovery takes the lost challenge for one of the first path and resends to the old address.
  After about 0.5 s it drops the connection without a CONNECTION_CLOSE and answers with a
  stateless reset. RFC 9000 §8.2.4 recommends waiting three times the larger of the current
  PTO and the new path's initial PTO, about 3 s.
  The reset only answers a packet: when we have acknowledged everything and send nothing
  more, the case ends in our idle timeout instead. That silence does not prove the server dropped
  the connection, so only the reset counts as proof. Without the server's keys a lost challenge
  looks like any other lost packet, so a cell with no key log stays failed too.
  After a rebind between our Finished and its first ACK, it sends the new address no
  challenge at all, even with credit for a full datagram, and ends in the same reset. That
  still counts as a failure.
- quiche client, `handshakeloss`: with its Finished unacknowledged, every other PTO probes
  only 1-RTT, which doubles the wait for the next Finished. RFC 9002 §6.2.1 forbids an
  Application Data PTO before the handshake is confirmed.
- quinn server, `handshakeloss` and `handshakecorruption`: each lost ServerHello shrinks
  its congestion window, while Handshake packets the client has no keys for stay in
  flight. Once they fill the window, a pending ServerHello blocks every Initial packet,
  even the ACK of our PING, and its PTO probes only Handshake, so the handshake idles
  out. RFC 9002 §7 exempts ACK-only packets from congestion control and RFC 9000 §13.2.1
  requires that ACK at once.
- quinn client, `handshakeloss` and `handshakecorruption`: the same fault from the other side.
  Each lost Finished shrinks its congestion window, while 1-RTT packets we cannot read before
  that Finished stay in flight. The pending Finished then blocks every Handshake packet, even
  the ACK of our PINGs, and its PTO probes only 1-RTT, which RFC 9002 §6.2.1 forbids before
  the handshake is confirmed.
- quinn client, `handshakeloss` and `handshakecorruption`: its PTO backoff survives the end of
  the handshake, where RFC 9002 §6.2.2 requires a reset. After a slow handshake, a request
  lost with the Finished waits for the old backoff, 25 s in one trace, and idles out.
- quinn server, `rebind-port` and `rebind-addr`: its first PATH_CHALLENGE to the new address
  leaves in a 1,452-byte datagram. If that is lost and the client's ACKs since the rebind add
  up to under 484 bytes, three times what arrived (RFC 9000 §8.1) does not allow a second.
  It then returns to the old address, which the simulator no longer delivers to. An early
  rebind does this, while ACKs are still short.
- quiche server, `handshakeloss` and `handshakecorruption`: after its last ServerHello is
  lost it never sends another, though it still acknowledges our PINGs. Each loss shrinks its
  congestion window, while Handshake packets the client has no keys for stay in flight. Once
  they fill the window, the pending ServerHello waits, and its PTO probes only Handshake,
  which puts more in flight. RFC 9000 §13.3 requires lost CRYPTO data to be sent again.

Three more failures of the rebind cases are neither side's fault:
- msquic client, `rebind-port` and `rebind-addr`, "First server packet on new path did not
  contain a PATH_CHALLENGE frame": the challenge can be there and undecoded. msquic's
  connection ID is empty, so tshark finds the connection by address, and it does not learn
  a new address from a datagram that opens with a Handshake packet. It takes a server
  stalled in the handshake until the first rebind at 1 s. The server's qlog shows the
  challenge, and the same data comes back in msquic's PATH_RESPONSE.
- msquic server, `rebind-addr`: the address can change just after our ACK of the last byte
  in flight. The server's next flight then goes to the old address and is lost, and a
  receiver with nothing to acknowledge sends nothing that would show the new one. Both
  sides wait until the idle timeout.
- msquic client, "Expected exactly 1 handshake. Got: 2": the first rebind lost our
  ServerHello, so the client's Initial came again from the new address. We match an
  Initial by address and connection ID, and it opened a second connection, which finished
  the download. This is the `not_tested` case above.

Build the verdict tool from the checkout root with
  hirsel build qns/verdict --frozen --package-store vendor --grant Stdout --dir results -o qns/verdict-tool
Usage: run.py run --scratch DIR --peer quinn|quiche|msquic|ngtcp2|neqo [--roles server,client]
                  [--cases CASE,...] [--runner /tmp/ref-quic-interop-runner]
       run.py summary --scratch DIR
"""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

import capture

RUNNER_COMMIT = '5e698b2'
IMAGE = 'hirsel-qns:local'
PROJECT = 'hirsel-qns'
# The spec's Q5 cases as runner tests. The spec's `multiconnect` is the endpoint case the
# runner's handshakeloss and handshakecorruption tests start; it has no test of its own.
CASES = ['handshake', 'transfer', 'retry', 'keyupdate', 'chacha20',
         'rebind-port', 'rebind-addr', 'ecn', 'amplificationlimit', 'blackhole', 'handshakeloss',
         'transferloss', 'handshakecorruption', 'transfercorruption', 'resumption', 'zerortt',
         'connectionmigration']
# Where msquic's server writes its keys, in its own log directory.
MSQUIC_KEYS = 'challenge-keys.log'
# The cases of each (peer, Hirsel's role). A run and the summary require exactly these.
# In connectionmigration the server offers a preferred address and the client must move to it
# (RFC 9000 §9.6). As clients, quinn only stores the connection ID offered with it, msquic has
# the move as a TODO and quiche does not decode the parameter, so none of them can test our
# server. ngtcp2's client does move, so it runs that case, and only that one: the other three
# already cover the rest. With Hirsel as client the case depends on the peer's server. neqo's
# drops a connection whose client probes before it has offered a spare connection ID, so it
# runs that case too.
CELLS = {
    **{(peer, 'server'): [case for case in CASES if case != 'connectionmigration']
       for peer in ('quinn', 'quiche', 'msquic')},
    **{(peer, 'client'): CASES for peer in ('quinn', 'quiche', 'msquic')},
    ('ngtcp2', 'server'): ['connectionmigration'],
    ('neqo', 'client'): ['connectionmigration'],
}
# The simulator gives up when the server container is not listening within 10 s, which a busy
# Docker host can exceed. A second -t overrides that; clients wait 30 s for the simulator.
SERVER_WAIT = ('"WAITFORSERVER=server:443 "', '"WAITFORSERVER=\'-t 25s server:443\' "')

def docker(*args):
    return subprocess.run(['docker', *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def reclaim(runner):
    """Remove the runner's containers and networks, which it never does itself.

    Their names and subnets are fixed, so any that remain block the next run. Ours are
    orphans here, because we hold the runner's lock. Others go unforced: Docker refuses to
    remove a running container or a network in use, so another live run stops this one."""
    label = '{{.Label "com.docker.compose.project%s"}}'
    rows = docker('ps', '-a', '--format',
                  '\t'.join(['{{.ID}}', '{{.Names}}', '{{.Networks}}', label % '', label % '.working_dir']))
    for row in rows.splitlines():
        container, name, networks, project, directory = row.split('\t')
        if name in ('sim', 'server', 'client') and any(
                n.endswith(('_leftnet', '_rightnet')) for n in networks.split(',')):
            force = ['-f'] if (project, directory) == (PROJECT, str(runner)) else []
            docker('rm', *force, container)
    for name in ('leftnet', 'rightnet'):
        for network in docker('network', 'ls', '-q', '--filter',
                              f'label=com.docker.compose.network={name}').split():
            docker('network', 'rm', network)


@contextlib.contextmanager
def exclusive(runner):
    """Hold `runner` for one run, with no QNS containers or networks before or after it."""
    lock = os.open(runner, os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(f'another run is using {runner}')
        for number in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(number) != signal.SIG_IGN:  # nohup
                signal.signal(number, lambda received, _: sys.exit(128 + received))
        reclaim(runner)
        try:
            yield
        finally:
            reclaim(runner)
    finally:
        os.close(lock)


def run(args):
    cells = {(args.peer, role): args.cases.split(',') if args.cases else CELLS.get((args.peer, role))
             for role in (args.roles.split(',') if args.roles
                          else [role for peer, role in CELLS if peer == args.peer])}
    for (peer, role), cases in cells.items():
        if not cases:
            raise SystemExit(f'CELLS has no cases for {peer} with Hirsel as {role}')
    runner = args.runner.resolve()
    head = subprocess.check_output(['git', '-C', str(runner), 'rev-parse', 'HEAD'], text=True).strip()
    if not head.startswith(RUNNER_COMMIT):
        raise SystemExit(f'{runner} is at {head}, not the interop runner {RUNNER_COMMIT}')
    implementations = runner / 'implementations_quic.json'
    table = json.loads(implementations.read_text())
    table['hirsel'] = {'image': IMAGE, 'url': 'https://github.com/hirsel-lang/quic', 'role': 'both'}
    implementations.write_text(json.dumps(table, indent=2))
    interop = runner / 'interop.py'
    source = interop.read_text()
    if SERVER_WAIT[1] not in source:
        if source.count(SERVER_WAIT[0]) != 1:
            raise SystemExit(f'{interop} does not set WAITFORSERVER as expected')
        interop.write_text(source.replace(*SERVER_WAIT))
    subprocess.run(['docker', 'build', '-q', '-t', IMAGE, str(args.scratch / 'context')], check=True)
    results = args.scratch / 'results'
    results.mkdir(exist_ok=True)
    with exclusive(runner):
        for (_, role), cases in cells.items():
            server, client = ('hirsel', args.peer) if role == 'server' else (args.peer, 'hirsel')
            name = f'{args.peer}-{role}'
            if run_cases(runner, results, name, server, client, ','.join(cases)):
                judge(runner, results, name, server, client)
    return summarize(results, cells)


def run_cases(runner, results, name, server, client, cases):
    # The runner's own exit status only says some case did not succeed; the JSON
    # judged below is the verdict.
    # A runner crash must not inherit a previous run's verdict in a reused scratch dir.
    (results / f'{name}.json').unlink(missing_ok=True)
    environment = dict(os.environ, COMPOSE_PROJECT_NAME=PROJECT)
    if server == 'msquic':
        environment['SERVER_PARAMS'] = f'-sslkeylogfile:/logs/{MSQUIC_KEYS}'
    with open(results / f'{name}.out', 'w') as out:
        # The runner dies with us, or it would start more containers after a SIGKILL.
        subprocess.run(['setpriv', '--pdeathsig', 'KILL', sys.executable, 'run.py',
                        '-d', '-s', server, '-c', client, '-t', cases,
                        '-l', str(results / f'logs-{name}'), '-j', str(results / f'{name}.json')],
                       cwd=runner, env=environment, stdout=out, stderr=subprocess.STDOUT)
    return (results / f'{name}.json').exists()


def classify(server, case, cell):
    if server == 'quinn' and case in ('handshakeloss', 'handshakecorruption') \
            and capture.server_stopped_answering_initials(cell):
        return 'peer_fault'
    if server == 'quinn' and case == 'rebind-port' and capture.server_lost_its_only_path_check(cell):
        return 'peer_fault'
    if server == 'msquic' and case in ('rebind-port', 'rebind-addr') \
            and capture.server_dropped_the_unchecked_path(cell, MSQUIC_KEYS):
        return 'peer_fault'
    if case in ('rebind-port', 'rebind-addr') and capture.rebind_before_confirmation(cell):
        return 'not_tested'
    return 'failed'


def judge(runner, results, name, server, client):
    path = results / f'{name}.json'
    table = json.loads(path.read_text())
    cell = lambda run, case: results / f'logs-{run}' / f'{server}_{client}' / case
    notes = []
    if len(table.get('results', [])) != 1:
        return  # The native verdict rejects missing or extra rows.
    for item in table['results'][0]:
        case = item['name']
        if item['result'] != 'failed':
            continue
        result, runs = classify(server, case, cell(name, case)), 1
        while result == 'not_tested' and runs < 3:
            again = f'{name}-again-{case}-{runs}'
            runs += 1
            if not run_cases(runner, results, again, server, client, case):
                result = 'failed'
                break
            retry = json.loads((results / f'{again}.json').read_text())
            rows = retry.get('results', [])
            if (retry.get('servers') != [server] or retry.get('clients') != [client]
                    or len(rows) != 1 or len(rows[0]) != 1 or rows[0][0].get('name') != case):
                result = 'failed'
                break
            result = rows[0][0]['result']
            if result == 'failed':
                result = classify(server, case, cell(again, case))
            elif result != 'succeeded':
                result = 'not_tested'
        if result == 'failed' and runs == 1:
            continue
        item.update(result=result, runner_result='failed', runs=runs)
        notes.append(f'{case}: {result} after {runs} run(s)')
    path.write_text(json.dumps(table))
    for note in notes:
        print(f'::warning title={name}::{note}', flush=True)
    if notes and 'GITHUB_STEP_SUMMARY' in os.environ:
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
            summary.writelines(f'- {name} {note}\n' for note in notes)


def summarize(results, cells=CELLS):
    tool = Path(__file__).with_name('verdict-tool').resolve()
    failed = False
    for (peer, role), cases in cells.items():
        if subprocess.run([tool, f'{peer}-{role}', *cases], cwd=results.parent).returncode:
            failed = True
    return int(failed)


def check_verdict():
    """Exercise the built checker and the same full-matrix summary used in CI."""
    with tempfile.TemporaryDirectory() as scratch:
        results = Path(scratch) / 'results'
        results.mkdir()
        records = {}
        for (peer, role), cases in CELLS.items():
            server, client = ('hirsel', peer) if role == 'server' else (peer, 'hirsel')
            records[peer, role] = {'servers': [server], 'clients': [client],
                                   'results': [[{'name': case, 'result': 'succeeded'} for case in cases]]}
            (results / f'{peer}-{role}.json').write_text(json.dumps(records[peer, role]))
        if summarize(results):
            raise SystemExit('complete matrix failed')
        for peer, role in CELLS:
            path = results / f'{peer}-{role}.json'
            path.unlink()
            if not summarize(results):
                raise SystemExit(f'missing {peer}-{role} passed')
            path.write_text(json.dumps(records[peer, role]))
        peer, role = 'quinn', 'client'
        cell = {(peer, role): CELLS[peer, role]}
        record, path = records[peer, role], results / f'{peer}-{role}.json'
        row = record['results'][0]
        for label, rows in [('missing case', [row[:-1]]), ('duplicate', [row[:-1] + row[:1]]),
                            ('extra pair', [row, row]), ('empty', [])]:
            path.write_text(json.dumps(dict(record, results=rows)))
            if not summarize(results, cell):
                raise SystemExit(f'{label} passed')
        path.write_text(json.dumps(dict(record, servers=['hirsel'], clients=[peer])))
        if not summarize(results, cell):
            raise SystemExit('wrong role passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run')
    r.add_argument('--runner', type=Path, default=Path('/tmp/ref-quic-interop-runner'))
    r.add_argument('--peer', required=True, choices=sorted({peer for peer, _ in CELLS}))
    r.add_argument('--roles', help='default: every role CELLS has for the peer')
    r.add_argument('--cases', help='default: the cases CELLS has for the peer and role')
    s = sub.add_parser('summary')
    sub.add_parser('check-verdict')
    for p in (r, s):
        p.add_argument('--scratch', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'check-verdict':
        return check_verdict()
    args.scratch = args.scratch.resolve()
    args.scratch.mkdir(parents=True, exist_ok=True)
    return {'run': run, 'summary': lambda a: summarize(a.scratch / 'results')}[args.command](args)


if __name__ == '__main__':
    raise SystemExit(main())
