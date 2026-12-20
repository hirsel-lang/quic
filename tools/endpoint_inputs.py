"""The CorpusManifest interop.py and qns/run.py build an endpoint from: the released
toolchain's own core and std sources (hirsel-core-toolchain.json beside COMPILER), and
each package's source map as that compiler reads it (`hirsel config export`).
bitpack comes from a clone at the revision quic's hirsel.hdata locks.
"""
import argparse
import json
from pathlib import Path
import subprocess

QUIC = Path(__file__).resolve().parent.parent


def toolchain(compiler):
    prefix = compiler.resolve().parent
    return prefix, json.loads((prefix / 'hirsel-core-toolchain.json').read_text())


def exported(compiler, package):
    """The pkg_v1.Package record of PACKAGE/hirsel.hdata, as the compiler reads it."""
    out = subprocess.run([str(compiler), 'config', 'export', 'hirsel.hdata', '--json'], cwd=package,
                         capture_output=True, text=True)
    if out.returncode:
        raise SystemExit(f'{package}/hirsel.hdata: {out.stdout}{out.stderr}')
    description = json.loads(out.stdout)['result']
    if description['root'] != 'pkg_v1.Package':
        raise SystemExit(f'{package}/hirsel.hdata: expected a pkg_v1.Package')
    return description['value']


def module(path):
    """A toolchain source's module: its directories, then its stem up to the first `-`
    (std's `http-server.hirsel` is module `http`)."""
    *dirs, stem = path.with_suffix('').parts
    return [*dirs, stem.split('-', 1)[0]]


def library(compiler, name):
    """The toolchain's own sources for core or std."""
    prefix, manifest = toolchain(compiler)
    base = prefix / manifest['products'][name] / 'sources' / name
    return [{'file': str(f), 'modules': module(f.relative_to(base)), 'signatures': name == 'core'}
            for f in sorted(base.rglob('*.hirsel'))]


def sources(root, member):
    return [{'file': str(root / file), 'modules': module.split('.'), 'signatures': False}
            for file, module in member['sources']]


def bitpack_rev(member):
    """The Git revision quic's manifest locks bitpack to."""
    [binding] = [d for alias, d in member['dependencies'] if alias == 'bitpack']
    return binding['fields']['locator']['fields']['rev']


def bitpack_checkout(member, bitpack):
    """BITPACK must be a clone at the Git revision quic's manifest locks."""
    rev = bitpack_rev(member)
    head = subprocess.check_output(['git', '-C', str(bitpack), 'rev-parse', 'HEAD'], text=True).strip()
    if head != rev:
        raise SystemExit(f'{bitpack} is at {head}, not the locked bitpack {rev}')
    return bitpack


def write(compiler, bitpack, entry, entry_file, path):
    """Write the CorpusManifest for package ENTRY whose `main` module is ENTRY_FILE."""
    quic_member = exported(compiler, QUIC)
    aliases = sorted(alias for alias, _ in quic_member['dependencies'])
    if aliases != ['bitpack', 'std']:
        raise SystemExit(f'quic depends on {aliases}; endpoint_inputs.py knows bitpack and std')
    bitpack = bitpack_checkout(quic_member, bitpack.resolve())
    core, std = {'name': 'core', 'version': '1'}, {'name': 'std', 'version': '1'}
    bits, quic = {'name': 'bitpack', 'version': '1'}, {'name': 'quic', 'version': '1'}
    packages = [
        {'package': core, 'dependencies': [], 'sources': library(compiler, 'core')},
        {'package': std, 'dependencies': [core], 'sources': library(compiler, 'std')},
        {'package': bits, 'dependencies': [core, std], 'sources': sources(bitpack, exported(compiler, bitpack))},
        {'package': quic, 'dependencies': [core, std, bits], 'sources': sources(QUIC, quic_member)},
        {'package': {'name': entry, 'version': '1'}, 'dependencies': [core, std, quic],
         'sources': [{'file': str(entry_file), 'modules': ['main'], 'signatures': False}]},
    ]
    path.write_text(json.dumps({'core': core, 'packages': packages}))
    return path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Print the bitpack revision quic locks.')
    parser.add_argument('--compiler', type=Path, required=True)
    print(bitpack_rev(exported(parser.parse_args().compiler, QUIC)))
