# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The release checks accept what may be released and refuse the rest.

Every test runs ci/release.py on a small repository of its own. Only
the answers of the GitHub API are made up.
"""
import importlib.util
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'release.yml'

# The published tag object v1.0.3, byte for byte.
SIGNED_TAG = b"""\
object 01d97cd92c39f38e4ef258fd2e1b9c659965270c
type commit
tag v1.0.3
tagger Denis Mingulov <denis@mingulov.com> 1797608073 +0200

MojoBPF 1.0.3 Beta

Beta-Host-Lanes-v1: 01d97cd92c39f38e4ef258fd2e1b9c659965270c
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgoCbUrP/v2vTABHwHs6wXpv97PA
nOKCc8W5RTAHgW1wUAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQLKiYTTm7CDcovbnfLqPGfAdIUZXhdrVAdIPR5PhoRKqQICq//wmV6yysmFYZeAZ06
rh4DsndzdgqDN0DKaryA4=
-----END SSH SIGNATURE-----
"""


class Repo:
    """A repository with one releasable commit on main."""

    def __init__(self, root, module):
        self.root, self.module = root, module
        self.git('init', '--quiet', '--initial-branch=main')
        self.write('docs/allowed_signers', (ROOT / 'docs/allowed_signers').read_text(encoding='utf-8'))
        self.release('2.3.4')

    def git(self, *args, data=None):
        done = subprocess.run(
            ['git', '-c', 'user.name=Test', '-c', 'user.email=test@localhost.invalid',
             '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args],
            cwd=self.root, input=data, capture_output=True, check=True, timeout=60)
        return done.stdout.decode().strip()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def commit(self):
        self.git('add', '--all')
        self.git('commit', '--quiet', '--allow-empty', '--message', 'change')

    def push(self):
        self.git('update-ref', self.module.MAIN, 'HEAD')

    def release(self, version, title=None):
        self.write('pyproject.toml', f'[project]\nversion = "{version}"\n')
        self.write('pixi.toml', f'[workspace]\nversion = "{version}"\n')
        self.write('src/mojobpf/__init__.py', f'__version__ = "{version}"\n')
        self.write(f'docs/release-notes-{version}.md', f'# {title or "MojoBPF " + version}\n')
        self.commit()
        self.push()


@pytest.fixture
def release(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location('release', ROOT / 'ci' / 'release.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, 'ROOT', tmp_path)
    monkeypatch.delenv('GITHUB_ACTIONS', raising=False)
    monkeypatch.delenv('GITHUB_OUTPUT', raising=False)
    return module


@pytest.fixture
def repo(release, tmp_path):
    return Repo(tmp_path, release)


@pytest.fixture
def github(release, monkeypatch):
    """Answer like GitHub does for a commit with a green run on main."""
    answers = SimpleNamespace(
        runs=[{'id': 7, 'run_number': 1, 'status': 'completed', 'conclusion': 'success', 'html_url': 'RUN'}],
        reports=[{'expired': False}], asked=[])

    def api(path):
        answers.asked.append(path)
        if path.startswith('actions/workflows/ci.yml/runs?'):
            return {'workflow_runs': answers.runs}
        assert path == 'actions/runs/7/artifacts?name=kernel-report'
        return {'artifacts': answers.reports}
    monkeypatch.setattr(release, 'api', api)
    return answers


@pytest.mark.parametrize('version, title, beta, prerelease', [
    ('2.3.4', 'MojoBPF 2.3.4', 'false', 'false'),
    ('2.3.4', 'MojoBPF 2.3.4 release notes', 'false', 'false'),
    ('2.3.4', 'MojoBPF 2.3.4 Beta', 'true', 'true'),
    ('2.3.4rc1', 'MojoBPF 2.3.4rc1', 'false', 'true'),
])
def test_green_commit_on_main_passes(release, repo, github, monkeypatch, tmp_path_factory,
                                     version, title, beta, prerelease):
    repo.release(version, title)
    output = tmp_path_factory.mktemp('output') / 'github-output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    assert release.main(['check']) == 0
    assert output.read_text() == f'version={version}\nrun=7\nbeta={beta}\nprerelease={prerelease}\n'
    # Another commit's run, or one of a pull request, must not count.
    head = repo.git('rev-parse', 'HEAD')
    assert github.asked[0] == f'actions/workflows/ci.yml/runs?head_sha={head}&event=push&branch=main'


def refusal(release, capsys, *args):
    assert release.main(['check', *args]) == 1
    return capsys.readouterr().err


@pytest.mark.parametrize('runs, message', [
    ([], 'CI has no run for a push'),
    ([{'status': 'in_progress', 'conclusion': None}], 'CI is still running: wait for RUN'),
    ([{'conclusion': 'failure'}], 'CI ended with failure: RUN'),
    ([{'conclusion': 'cancelled'}], 'CI ended with cancelled: RUN'),
    ([{}, {'run_number': 2, 'conclusion': 'failure'}], 'CI ended with failure: RUN'),
])
def test_commit_without_a_green_ci_run_is_refused(release, repo, github, capsys, runs, message):
    github.runs = [{**github.runs[0], **run} for run in runs]
    assert message in refusal(release, capsys)


@pytest.mark.parametrize('reports, message', [([], 'is missing'), ([{'expired': True}], 'has expired')])
def test_commit_without_its_kernel_report_is_refused(release, repo, github, capsys, reports, message):
    github.reports = reports
    error = refusal(release, capsys)
    assert f'the kernel test report of RUN {message}' in error and 're-run all jobs' in error


def test_commit_outside_main_is_refused(release, repo, github, capsys):
    main = repo.git('rev-parse', 'HEAD')
    repo.commit()
    head = repo.git('rev-parse', 'HEAD')
    assert f'{head} is not on main' in refusal(release, capsys)
    # A rehearsal may name another commit, and main may have moved on.
    repo.push()
    assert release.main(['check', '--commit', main]) == 0


@pytest.mark.parametrize('name', ['pyproject.toml', 'pixi.toml', 'src/mojobpf/__init__.py'])
def test_version_sites_must_agree(release, repo, github, capsys, name):
    repo.write(name, (repo.root / name).read_text().replace('2.3.4', '2.3.5'))
    error = refusal(release, capsys)
    assert 'the versions differ' in error and f'{name} has 2.3.5' in error


@pytest.mark.parametrize('version', ['2.3', '2.3.4-rc1', '2.3.4.dev1', 'v2.3.4'])
def test_version_that_packaging_would_respell_is_refused(release, repo, github, capsys, version):
    repo.release(version)
    assert f'{version} is not a version like' in refusal(release, capsys)


def test_release_notes_must_exist_for_this_version(release, repo, github, capsys):
    repo.release('2.3.4', 'MojoBPF 2.3.3')
    assert 'has the title "MojoBPF 2.3.3"' in refusal(release, capsys)
    (repo.root / 'docs/release-notes-2.3.4.md').unlink()
    assert 'docs/release-notes-2.3.4.md is missing' in refusal(release, capsys)


def test_all_problems_are_reported_at_once(release, repo, github, capsys, monkeypatch):
    monkeypatch.setenv('GITHUB_ACTIONS', 'true')
    repo.commit()
    github.runs = []
    (repo.root / 'docs/release-notes-2.3.4.md').unlink()
    lines = refusal(release, capsys).splitlines()
    assert len(lines) == 3 and all(line.startswith('::error::') for line in lines), lines


def test_signature_of_a_published_tag_is_accepted(release, repo):
    repo.git('update-ref', 'refs/tags/v1.0.3', repo.git('hash-object', '-t', 'tag', '-w', '--stdin', data=SIGNED_TAG))
    assert release.check_signature('v1.0.3') == []


def test_changed_unsigned_and_lightweight_tags_are_refused(release, repo):
    changed = SIGNED_TAG.replace(b'1.0.3 Beta', b'1.0.4 Beta')
    repo.git('update-ref', 'refs/tags/changed', repo.git('hash-object', '-t', 'tag', '-w', '--stdin', data=changed))
    repo.git('tag', '--annotate', '--message', 'unsigned', 'unsigned')
    repo.git('tag', 'lightweight')
    for tag in ('changed', 'unsigned', 'lightweight', 'absent'):
        assert 'no valid signature' in release.check_signature(tag)[0], tag


def test_only_keys_listed_on_main_are_trusted(release, repo):
    repo.git('update-ref', 'refs/tags/v1.0.3', repo.git('hash-object', '-t', 'tag', '-w', '--stdin', data=SIGNED_TAG))
    # A key of the same form that did not make the signature.
    other = 'AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f'
    listed = repo.root / 'docs/allowed_signers'
    trusted = listed.read_text()
    listed.write_text(f'denis@mingulov.com namespaces="git" ssh-ed25519 {other}\n')
    repo.commit()
    repo.push()
    # The tagged tree cannot bring its own key.
    listed.write_text(trusted)
    repo.commit()
    assert 'no valid signature' in release.check_signature('v1.0.3')[0]


def test_tag_must_name_the_version_and_the_commit(release, repo, github, capsys, monkeypatch):
    monkeypatch.setattr(release, 'check_signature', lambda tag: [])
    repo.git('tag', 'v2.3.4')
    repo.git('tag', 'v9.9.9')
    assert release.main(['check', '--tag', 'v2.3.4']) == 0
    assert 'tag v9.9.9 does not match version 2.3.4' in refusal(release, capsys, '--tag', 'v9.9.9')
    repo.commit()
    repo.push()
    assert 'tag v2.3.4 does not point at the checked commit' in refusal(release, capsys, '--tag', 'v2.3.4')


def test_missing_answer_from_github_stops_the_check(release, repo, monkeypatch):
    answer = subprocess.CompletedProcess([], 1, '', 'HTTP 403')
    monkeypatch.setattr(release, 'subprocess', SimpleNamespace(run=lambda *args, **kwargs: answer))
    with pytest.raises(SystemExit, match='HTTP 403'):
        release.check_ci('0' * 40)


def test_compare_requires_the_same_files_and_bytes(release, tmp_path, capsys):
    def wheel(name, year, files):
        with zipfile.ZipFile(tmp_path / name, 'w') as archive:
            for member, data in files.items():
                archive.writestr(zipfile.ZipInfo(member, (year, 1, 1, 0, 0, 0)), data)
        return str(tmp_path / name)

    first = wheel('first', 2025, {'a': '1', 'b': '2'})
    assert release.main(['compare', first, wheel('later', 2026, {'b': '2', 'a': '1'})]) == 0
    for files, name in (({'a': '1', 'b': '3'}, 'b'), ({'a': '1'}, 'b'), ({'a': '1', 'b': '2', 'c': ''}, 'c')):
        assert release.main(['compare', first, wheel('other', 2025, files)]) == 1
        assert f'release: {name} differs' in capsys.readouterr().err
    empty = wheel('empty', 2025, {})
    assert release.main(['compare', empty, empty]) == 1


def test_only_a_pushed_tag_can_attest_or_publish():
    head, jobs = WORKFLOW.read_text(encoding='utf-8').split('\njobs:\n')
    assert re.search(r'^  push:\n    tags: \["v\*\.\*\.\*"\]\n  workflow_dispatch:$', head, re.M)
    parts = re.split(r'^  ([\w-]+):\n', jobs, flags=re.M)
    jobs = dict(zip(parts[1::2], parts[2::2]))
    writes = {name: re.findall(r'^      ([\w-]+): write$', job, re.M) for name, job in jobs.items()}
    assert writes == {'check': [], 'build': [], 'attest': ['id-token', 'attestations'], 'publish': ['contents']}
    for name in ('attest', 'publish'):
        assert "\n    if: github.event_name == 'push'\n" in '\n' + jobs[name], name
        # No repository code runs next to these tokens.
        assert 'actions/checkout@' not in jobs[name] and './' not in jobs[name], name
    assert 'needs: check\n' in jobs['build'] and 'needs: build\n' in jobs['attest']
    assert 'needs: [check, attest]\n' in jobs['publish'] and '--verify-tag' in jobs['publish']
