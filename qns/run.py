#!/usr/bin/env python3
"""Law Q5 `interop_runner_cases` (docs/spec/quic.md): the QUIC Interop Runner's cases
against quinn, quiche and msquic, in both roles.

`build` compiles endpoint.hirsel (LLVM release) with the given released compiler and
stages a Docker build context: the binary, run_endpoint.sh and the Dockerfile.
`run` builds the image from that context and runs the runner (a clone outside the repo at
RUNNER_COMMIT) on this host against one peer, with Hirsel in each requested role. Each
run writes `<peer>-<role>.json`; the run fails when a JSON is missing, has no succeeded
case, or has a failed one. It needs Docker and tshark >= 4.5 (the workflow installs them).

The oracle is the runner's own checks on its pcaps and downloaded files. Cases a peer
cannot decrypt without a key log come back `unsupported` from the runner; Hirsel never
exports keys (TLS-8), so those cells rest on the peer's SSLKEYLOGFILE. Cases
run_endpoint.sh declines (exit 127) are `unsupported` too.

Usage: run.py build --compiler HIRSEL --scratch DIR [--bitpack /tmp/ref-bitpack]
       run.py run --scratch DIR --peer quinn|quiche|msquic [--roles server,client]
                  [--runner /tmp/ref-quic-interop-runner]
       run.py summary --scratch DIR
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
import endpoint_inputs  # noqa: E402

RUNNER_COMMIT = '5e698b2'
IMAGE = 'hirsel-qns:local'
# The spec's Q5 cases as runner tests. The spec's `multiconnect` is the endpoint case the
# runner's handshakeloss and handshakecorruption tests start; it has no test of its own.
CASES = ['handshake', 'transfer', 'retry', 'keyupdate', 'chacha20',
         'rebind-port', 'rebind-addr', 'ecn', 'amplificationlimit', 'blackhole', 'handshakeloss',
         'transferloss', 'handshakecorruption', 'transfercorruption']
PEERS = ['quinn', 'quiche', 'msquic']
ROLES = ['server', 'client']
GRANTS = ['--grant', 'Clock', '--grant', 'Random', '--grant', 'Stdout',
          '--grant', 'Net=UdpBind 0.0.0.0/0 1-65535;UdpSend 0.0.0.0/0 1-65535',
          '--dir', '/www', '--dir', '/downloads', '--dir', '/hq']


def build(args):
    context = args.scratch / 'context'
    shutil.rmtree(context, ignore_errors=True)
    context.mkdir(parents=True)
    inputs = endpoint_inputs.write(args.compiler, args.bitpack, 'quic_qns', HERE / 'endpoint.hirsel',
                                   args.scratch / 'inputs.json')
    command = [str(args.compiler), 'build', '--source-core', '--inputs', str(inputs),
               '--store', str(args.scratch / 'store'), '--entry', 'quic_qns@1/main/main',
               '--backend', args.backend, '--set', 'build.root_limit=1073741824',
               *GRANTS, '--json', '-o', str(context / 'endpoint')]
    result = subprocess.run(command, cwd=args.scratch, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stdout[-20000:] + result.stderr[-20000:])
    for name in ('Dockerfile', 'run_endpoint.sh'):
        shutil.copy(HERE / name, context / name)
    print(context)


def run(args):
    runner = args.runner.resolve()
    head = subprocess.check_output(['git', '-C', str(runner), 'rev-parse', 'HEAD'], text=True).strip()
    if not head.startswith(RUNNER_COMMIT):
        raise SystemExit(f'{runner} is at {head}, not the interop runner {RUNNER_COMMIT}')
    implementations = runner / 'implementations_quic.json'
    table = json.loads(implementations.read_text())
    table['hirsel'] = {'image': IMAGE, 'url': 'https://github.com/hirsel-lang/quic', 'role': 'both'}
    implementations.write_text(json.dumps(table, indent=2))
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
    """One line per peer and role with each case's verdict; 1 when a run is missing,
    succeeded nowhere, or failed a case."""
    stems = expected or sorted(p.stem for p in results.glob('*.json'))
    bad = 0
    for stem in stems:
        path = results / f'{stem}.json'
        if not path.is_file():
            print(f'{stem} MISSING: the runner wrote no result')
            bad += 1
            continue
        data = json.loads(path.read_text())
        cells = data['results'][0] if data.get('results') else []
        verdicts = [c['result'] for c in cells]
        failed = verdicts.count('failed')
        succeeded = verdicts.count('succeeded')
        print(f'{stem} succeeded={succeeded} failed={failed} unsupported={verdicts.count("unsupported")}',
              ' '.join(f'{c["name"]}={c["result"]}' for c in cells))
        bad += failed > 0 or succeeded == 0
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    b = sub.add_parser('build')
    b.add_argument('--compiler', type=Path, required=True)
    b.add_argument('--bitpack', type=Path, default=Path('/tmp/ref-bitpack'))
    b.add_argument('--backend', default='llvm', choices=['llvm', 'cranelift'])
    r = sub.add_parser('run')
    r.add_argument('--runner', type=Path, default=Path('/tmp/ref-quic-interop-runner'))
    r.add_argument('--peer', required=True, choices=PEERS)
    r.add_argument('--roles', default=','.join(ROLES))
    r.add_argument('--cases', default=','.join(CASES))
    s = sub.add_parser('summary')
    for p in (b, r, s):
        p.add_argument('--scratch', type=Path, required=True)
    args = parser.parse_args()
    args.scratch = args.scratch.resolve()
    args.scratch.mkdir(parents=True, exist_ok=True)
    return {'build': build, 'run': run, 'summary': lambda a: summarize(a.scratch / 'results')}[args.command](args)


if __name__ == '__main__':
    raise SystemExit(main())
