# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Checks that decide whether a commit may be released.

    python3 ci/release.py check [--tag vX.Y.Z] [--commit COMMIT]
    python3 ci/release.py compare A.whl B.whl

`check` lists everything that is wrong, not just the first problem. It
reads the versions and release notes from the checkout, the signature
and history from git, and the CI result from GitHub through `gh`.
Without a tag it checks the commit alone, as a rehearsal.

`compare` requires two wheels to hold the same files with the same
bytes. The containers differ in every build, because zip stores times.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = 'mingulov/mojobpf'
MAIN = 'refs/remotes/origin/main'
# The final and pre-release spellings that Python packaging leaves unchanged.
VERSION = re.compile(r'\d+\.\d+\.\d+((?:a|b|rc)\d+)?')


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, text=True, check=False)


def api(path):
    """Return the JSON answer of one GitHub API request."""
    done = subprocess.run(['gh', 'api', f'repos/{REPO}/{path}'], capture_output=True, text=True, check=False)
    if done.returncode:
        sys.exit(f'release: GitHub did not answer {path}: {done.stderr.strip()}')
    return json.loads(done.stdout)


def read_version():
    """Return the version and the problems with the files that state it."""
    init = (ROOT / 'src/mojobpf/__init__.py').read_text(encoding='utf-8')
    found = re.findall(r'^__version__ = "(.*)"$', init, re.M)
    sites = {
        'pyproject.toml': tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version'],
        'pixi.toml': tomllib.loads((ROOT / 'pixi.toml').read_text(encoding='utf-8'))['workspace']['version'],
        'src/mojobpf/__init__.py': found[0] if len(found) == 1 else None,
    }
    version = sites['pyproject.toml']
    problems = []
    if len(set(sites.values())) != 1:
        problems.append('the versions differ: ' + ', '.join(f'{path} has {value}' for path, value in sites.items()))
    if not VERSION.fullmatch(version):
        problems.append(f'{version} is not a version like 1.2.3 or 1.2.3rc1')
    return version, problems


def read_notes(version):
    """Return whether the notes announce a Beta, and what is wrong with them."""
    path = ROOT / 'docs' / f'release-notes-{version}.md'
    if not path.is_file():
        return False, [f'docs/{path.name} is missing: write the release notes']
    title = re.search(r'^# (.*)$', path.read_text(encoding='utf-8'), re.M)
    title = title[1].strip() if title else ''
    if title not in (f'MojoBPF {version}', f'MojoBPF {version} Beta', f'MojoBPF {version} release notes'):
        return False, [f'docs/{path.name} has the title "{title}", expected "MojoBPF {version}" or "MojoBPF {version} Beta"']
    return title.endswith(' Beta'), []


def check_signature(tag):
    """Require a tag object signed by a key that main lists today."""
    signers = git('show', f'{MAIN}:docs/allowed_signers')
    if signers.returncode:
        return [f'cannot read docs/allowed_signers from main: {signers.stderr.strip()}']
    with tempfile.NamedTemporaryFile('w', suffix='-allowed-signers') as trusted:
        trusted.write(signers.stdout)
        trusted.flush()
        done = git('-c', 'gpg.format=ssh', '-c', f'gpg.ssh.allowedSignersFile={trusted.name}',
                   'verify-tag', f'refs/tags/{tag}')
    if done.returncode:
        return [f'tag {tag} has no valid signature from docs/allowed_signers on main: {done.stderr.strip()}']
    return []


def check_tag(tag, version, commit):
    problems = check_signature(tag)
    if tag != f'v{version}':
        problems.append(f'tag {tag} does not match version {version}')
    if git('rev-parse', '--verify', f'refs/tags/{tag}^{{commit}}').stdout.strip() != commit:
        problems.append(f'tag {tag} does not point at the checked commit {commit}')
    return problems


def check_ci(commit):
    """Return the CI run on main that tested this commit, and what is wrong with it."""
    runs = api(f'actions/workflows/ci.yml/runs?head_sha={commit}&event=push&branch=main')['workflow_runs']
    if not runs:
        return None, [f'CI has no run for a push of {commit} to main: release a commit that was the tip '
                      'of a push to main, and wait for its run']
    run = max(runs, key=lambda item: item['run_number'])
    if run['status'] != 'completed':
        return None, [f'CI is still running: wait for {run["html_url"]}, then re-run this check']
    if run['conclusion'] != 'success':
        return None, [f'CI ended with {run["conclusion"]}: {run["html_url"]}. If the cause was outside the '
                      'code, re-run its failed jobs and then this check. Otherwise fix main and '
                      'release the fixed commit']
    reports = api(f'actions/runs/{run["id"]}/artifacts?name=kernel-report')['artifacts']
    if all(report['expired'] for report in reports):
        state = 'has expired' if reports else 'is missing'
        return None, [f'the kernel test report of {run["html_url"]} {state}: re-run all jobs of that run. '
                      'GitHub allows this for 30 days; after that, release a newer commit of main']
    return run['id'], []


def check(tag, commit):
    version, problems = read_version()
    beta, wrong = read_notes(version)
    problems += wrong
    if tag:
        problems += check_tag(tag, version, commit)
    ancestor = git('merge-base', '--is-ancestor', commit, MAIN)
    if ancestor.returncode:
        problems.append(f'{commit} is not on main: merge it first and tag the commit on main '
                        f'{ancestor.stderr.strip()}'.rstrip())
    run, wrong = check_ci(commit)
    problems += wrong
    if problems:
        prefix = '::error::' if os.environ.get('GITHUB_ACTIONS') else 'release: '
        for problem in problems:
            # A line break would end the workflow command.
            print(prefix + ' '.join(problem.split()), file=sys.stderr)
        return 1
    suffix = VERSION.fullmatch(version)[1]
    result = {'version': version, 'run': run, 'beta': json.dumps(beta),
              'prerelease': json.dumps(bool(beta or suffix))}
    lines = ''.join(f'{key}={value}\n' for key, value in result.items())
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(lines)
    print(f'release: {commit} passed every check\n{lines}', end='')
    return 0


def contents(path):
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def compare(first, second):
    one, two = contents(first), contents(second)
    differ = sorted(name for name in one.keys() | two.keys() if one.get(name) != two.get(name))
    for name in differ:
        print(f'release: {name} differs or is in one wheel only', file=sys.stderr)
    if not one or differ:
        return 1
    print(f'release: both wheels hold the same {len(one)} files')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    checker = commands.add_parser('check')
    checker.add_argument('--tag')
    checker.add_argument('--commit', default='HEAD')
    comparer = commands.add_parser('compare')
    comparer.add_argument('wheels', nargs=2)
    args = parser.parse_args(argv)
    if args.command == 'compare':
        return compare(*args.wheels)
    commit = git('rev-parse', '--verify', '--end-of-options', f'{args.commit or "HEAD"}^{{commit}}')
    if commit.returncode:
        sys.exit(f'release: no commit {args.commit} in this repository')
    return check(args.tag, commit.stdout.strip())


if __name__ == '__main__':
    sys.exit(main())
