#!/usr/bin/env python3
"""Law Q5 `interop_runner_cases` (docs/spec/quic.md): the QUIC Interop Runner's cases
against quinn, quiche and msquic, in both roles.

`run` builds the image from that context and runs the runner (a clone outside the repo at
RUNNER_COMMIT) on this host against one peer, with Hirsel in each requested role. Each
run writes `<peer>-<role>.json`; the run fails when a JSON is missing, has no succeeded
case, or has a failed one. It needs Docker and tshark >= 4.5 (the workflow installs them).

The oracle is the runner's own checks on its pcaps and downloaded files. Cases a peer
cannot decrypt without a key log come back `unsupported` from the runner; Hirsel never
exports keys (TLS-8), so those cells rest on the peer's SSLKEYLOGFILE. Cases
run_endpoint.sh declines (exit 127) are `unsupported` too.

Six peer faults fail a cell when the simulator drops the wrong packets. All still count
as failures, because the saved traces cannot tell them from a fault of ours: without keys, a
lost CONNECTION_CLOSE looks like msquic's lost challenge, and no trace shows why a peer
stopped sending.
- msquic server, `rebind-port` and `rebind-addr`: if its PATH_CHALLENGE to the new address is
  lost, it never sends that address another. It leaves `PathId` unset in its sent-packet records, so loss
  recovery takes the lost challenge for one of the first path and resends to the old address.
  After about 0.5 s it drops the connection without a CONNECTION_CLOSE and answers with a
  stateless reset. RFC 9000 §8.2.4 recommends waiting three times the larger of the current
  PTO and the new path's initial PTO, about 3 s.
  The reset only answers a packet: when we have acknowledged everything and send nothing
  more, the case ends in our idle timeout instead.
  After a rebind between our Finished and its first ACK, it sends the new address no
  challenge at all, even with credit for a full datagram, and ends in the same reset.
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
  the download. RFC 9000 §9 relies on a stable address during the handshake.

Build the verdict tool from the checkout root with
  hirsel build qns/verdict --frozen --package-store vendor --grant Stdout --dir results -o qns/verdict-tool
Usage: run.py run --scratch DIR --peer quinn|quiche|msquic [--roles server,client]
                  [--runner /tmp/ref-quic-interop-runner]
       run.py summary --scratch DIR
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

RUNNER_COMMIT = '5e698b2'
IMAGE = 'hirsel-qns:local'
# The spec's Q5 cases as runner tests. The spec's `multiconnect` is the endpoint case the
# runner's handshakeloss and handshakecorruption tests start; it has no test of its own.
CASES = ['handshake', 'transfer', 'retry', 'keyupdate', 'chacha20',
         'rebind-port', 'rebind-addr', 'ecn', 'amplificationlimit', 'blackhole', 'handshakeloss',
         'transferloss', 'handshakecorruption', 'transfercorruption']
PEERS = ['quinn', 'quiche', 'msquic']
ROLES = ['server', 'client']
# The simulator gives up when the server container is not listening within 10 s, which a busy
# Docker host can exceed. A second -t overrides that; clients wait 30 s for the simulator.
SERVER_WAIT = ('"WAITFORSERVER=server:443 "', '"WAITFORSERVER=\'-t 25s server:443\' "')

def run(args):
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
    for role in args.roles.split(','):
        server, client = ('hirsel', args.peer) if role == 'server' else (args.peer, 'hirsel')
        stem = results / f'{args.peer}-{role}'
        # The runner's own exit status only says some case did not succeed; the JSON
        # judged below is the verdict.
        with open(f'{stem}.out', 'w') as out:
            subprocess.run([sys.executable, 'run.py', '-d', '-s', server, '-c', client, '-t', args.cases,
                            '-l', str(results / f'logs-{args.peer}-{role}'), '-j', f'{stem}.json'],
                           cwd=runner, stdout=out, stderr=subprocess.STDOUT)
    return summarize(results, [f'{args.peer}-{role}' for role in args.roles.split(',')])


def summarize(results, expected=None):
    stems = expected or sorted(p.stem for p in results.glob('*.json'))
    return subprocess.run([Path(__file__).with_name('verdict-tool').resolve(), *stems],
                          cwd=results.parent).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run')
    r.add_argument('--runner', type=Path, default=Path('/tmp/ref-quic-interop-runner'))
    r.add_argument('--peer', required=True, choices=PEERS)
    r.add_argument('--roles', default=','.join(ROLES))
    r.add_argument('--cases', default=','.join(CASES))
    s = sub.add_parser('summary')
    for p in (r, s):
        p.add_argument('--scratch', type=Path, required=True)
    args = parser.parse_args()
    args.scratch = args.scratch.resolve()
    args.scratch.mkdir(parents=True, exist_ok=True)
    return {'run': run, 'summary': lambda a: summarize(a.scratch / 'results')}[args.command](args)


if __name__ == '__main__':
    raise SystemExit(main())
