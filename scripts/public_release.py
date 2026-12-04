"""Publish previously verified, native Gatebeam images from a protected push."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from acceptance_phases import SHARDS, MULTINODE_SHARDS, snapshot_images
from ci import ARCHES, DIGEST, ROLES, ROOT, STAGES, head, load
from ci_oci import inspect_oci
from product_version import read_version, SEMVER

VERSION_LABEL = 'org.opencontainers.image.version'
REVISION_LABEL = 'org.opencontainers.image.revision'
SOURCE_LABEL = 'org.opencontainers.image.source'


def semver_order(version):
    if SEMVER.fullmatch(version.encode('ascii')) is None:
        raise ValueError('expected SemVer 2.0.0')
    core, dash, suffix = version.split('+', 1)[0].partition('-')

    def number(part):
        return len(part), part

    identifiers = tuple((0, number(part)) if part.isdigit() else (1, part)
                        for part in suffix.split('.')) if dash else ()
    return tuple(map(number, core.split('.'))), not dash, identifiers


def release_version(before, after):
    old, new = semver_order(before), semver_order(after)
    if before == after:
        return None
    if new <= old:
        raise ValueError('new VERSION must increase SemVer precedence')
    return after


def registry_tag(version):
    semver_order(version)
    label = version.replace('+', '_')
    if len(label) > 128:
        return 'version-sha256-' + hashlib.sha256(version.encode()).hexdigest()
    return label


def command(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, capture_output=True, check=True, timeout=900, **kwargs).stdout


def plan():
    after = head()
    before = os.environ['PUSH_BEFORE']
    if not re.fullmatch(r'[a-f0-9]{40}', before) or before == '0' * 40:
        raise ValueError('a previous main commit is required')
    command('git', 'merge-base', '--is-ancestor', before, after)
    old = command('git', 'show', before + ':VERSION').removesuffix(b'\n').decode('ascii')
    version = release_version(old, read_version())
    if version is not None:
        output(version=version, tag=registry_tag(version))


def plan_verification():
    event = os.environ.get('GITHUB_EVENT_NAME')
    sha = head()
    if event == 'pull_request':
        base = os.environ.get('PR_BASE', '')
        if not re.fullmatch(r'[a-f0-9]{40}', base):
            raise ValueError('expected the pull request base commit')
        files = command('git', 'diff', '--name-only', '-z', base + '...' + sha).decode().split('\0')
        prefixes = ('.github/actions/native-acceptance/', '.github/workflows/acceptance.yml',
                    '.github/workflows/release-platform.yml', 'scripts/build-', 'scripts/public_release.py',
                    'scripts/install-', 'deploy/edge/', 'deploy/query/')
        if not any(name.startswith(prefixes) for name in files):
            return
    elif event != 'workflow_dispatch':
        raise ValueError('pull request or manual native release verification required')
    version = read_version()
    output(version=version, tag=registry_tag(version))


def build_identity(version, sha, arch):
    if arch not in ARCHES:
        raise ValueError('a native Linux architecture is required')
    folder = ROOT / '.work/artifacts'
    manifest = load(folder / 'manifest.json')
    if (manifest.get('source_commit') != sha or manifest.get('product_version') != version
            or manifest.get('source_dirty') is not False or len(manifest.get('artifacts', [])) != len(ROLES)):
        raise ValueError('image manifest does not match the clean release source')
    images = {}
    for role, actual in zip(ROLES, snapshot_images(), strict=True):
        tag = f'gatebeam-{role}:local'
        matches = [entry for entry in manifest['artifacts'] if tag in entry.get('RepoTags', [])]
        if (len(matches) != 1 or actual['Id'] != matches[0].get('Id')
                or tag not in actual['RepoTags'] or actual['Os'] != 'linux' or actual['Architecture'] != arch
                or not DIGEST.fullmatch(actual['Id'])):
            raise ValueError(f'build manifest does not describe the locally loaded {role} image')
        images[role] = actual['Id']
    return images


def candidate_identity(version, sha, arch):
    run, attempt = (os.environ[name] for name in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))
    if not all(re.fullmatch(r'[1-9][0-9]*', part) for part in (run, attempt)):
        raise ValueError('expected a GitHub run and attempt')
    return dict(version=version, commit=sha, architecture=arch, run=run, attempt=attempt,
                images=build_identity(version, sha, arch))


def record_identity():
    _, version, sha = release_context(allow_manual=True)
    identity = candidate_identity(version, sha, os.environ['GATEBEAM_TARGET_ARCH'])
    output(identity=json.dumps(identity, separators=(',', ':')))


def require_identity(version, sha, arch):
    reference = json.loads(os.environ.get('RELEASE_REFERENCE', '{}'))
    identity = candidate_identity(version, sha, arch)
    if identity != reference:
        raise ValueError(f'{arch} built image identity differs from the same-attempt release reference')
    return identity['images']


def validate_shard(result, group, sha):
    if group not in SHARDS:
        raise ValueError('unexpected release acceptance group')
    expected = [name for name in STAGES if name == 'fixed-images' or name in SHARDS[group]]
    stages = result.get('stages', [])
    if (result.get('source_commit') != sha or result.get('source_dirty') is not False
            or result.get('execution') != 'native' or result.get('acceptance_policy') != 'native-full20'
            or result.get('performance_certification') != 'route-budget-verified'
            or result.get('group') != group or result.get('group_complete') is not True
            or result.get('complete') is not False or result.get('required_stages') != list(STAGES)
            or result.get('group_stages') != expected or [stage.get('name') for stage in stages] != expected
            or result.get('multinode_suite') != MULTINODE_SHARDS.get(group)
            or any(type(stage.get('exit_code')) is not int or stage['exit_code'] != 0 for stage in stages)):
        raise ValueError(f'{group} did not run every required native release scenario')


def verify_shard():
    _, version, sha = release_context(allow_manual=True)
    group = os.environ['ACCEPTANCE_GROUP']
    validate_shard(load(ROOT / '.work/system-acceptance/results.json'), group, sha)
    require_identity(version, sha, os.environ['GATEBEAM_TARGET_ARCH'])
    print(f'{group} passed on the exact release images')


def output(**values):
    with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
        for name, value in values.items():
            stream.write(f'{name}={value}\n')


def release_context(*, allow_manual=False):
    repository = os.environ['GITHUB_REPOSITORY']
    version = os.environ['RELEASE_VERSION']
    event = os.environ.get('GITHUB_EVENT_NAME')
    main_push = event == 'push' and os.environ.get('GITHUB_REF') == 'refs/heads/main'
    if (not (main_push or allow_manual and event in ('workflow_dispatch', 'pull_request'))
            or not re.fullmatch(r'[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+', repository)
            or read_version() != version or registry_tag(version) != os.environ.get('RELEASE_TAG')):
        raise ValueError('expected the declared release on a push to main')
    return repository, version, head()


def registry_repository(repository, role):
    return f'ghcr.io/{repository.lower()}-{role}'


def image_labels(repository, version, sha):
    return {VERSION_LABEL: version, REVISION_LABEL: sha, SOURCE_LABEL: 'https://github.com/' + repository}


def stage():
    repository, version, sha = release_context()
    arch = os.environ['GATEBEAM_TARGET_ARCH']
    tested = require_identity(version, sha, arch)
    authfile = str(Path(os.environ['DOCKER_CONFIG']) / 'config.json')
    digests = {}
    for role in ROLES:
        with tempfile.TemporaryDirectory(prefix='gatebeam-tested-') as folder:
            archive = Path(folder) / 'tested.tar'
            command('docker', 'image', 'save', '--output', str(archive), 'gatebeam-' + role + ':local')
            image = inspect_oci(archive, arch, expected_labels=image_labels(repository, version, sha))
            # Docker's containerd and classic stores identify different OCI descriptors.
            if tested[role] not in (image['manifest_digest'], image['config_digest']):
                raise ValueError(f'exported {role} identity differs from the tested image')
            # Classic Docker exports uncompressed layers. Encode them for the
            # registry locally and require the tested config digest (including
            # the uncompressed layer digests) to survive the copy.
            compressed = Path(folder) / 'registry.tar'
            source = f'oci-archive:{compressed}:tested'
            command('skopeo', 'copy', '--format', 'oci', f'oci-archive:{archive}', source)
            shipping = inspect_oci(compressed, arch, expected_labels=image_labels(repository, version, sha))
            digest, config = shipping['manifest_digest'], shipping['config_digest']
            if config != image['config_digest']:
                raise ValueError(f'registry encoding changed the tested {role} image config')
            target = registry_repository(repository, role) + '@' + digest
            command('skopeo', 'copy', '--preserve-digests', '--dest-authfile', authfile, source, 'docker://' + target)
            remote = command('skopeo', 'inspect', '--raw', '--authfile', authfile, 'docker://' + target)
            if json.loads(remote)['config']['digest'] != config:
                raise ValueError(f'GHCR returned a different {role} image config')
            digests[role] = digest
    output(images=json.dumps(digests, separators=(',', ':')))


def validate_index(index, children, version, sha):
    annotations = index.get('annotations', {})
    manifests = index.get('manifests', [])
    expected = {(arch, digest) for arch, digest in children.items()}
    actual = {(m['platform']['architecture'], m['digest']) for m in manifests if m['platform']['os'] == 'linux'}
    if (index.get('schemaVersion') != 2 or index.get('mediaType') != 'application/vnd.oci.image.index.v1+json'
            or annotations.get(VERSION_LABEL) != version or annotations.get(REVISION_LABEL) != sha
            or len(manifests) != len(expected) or actual != expected):
        raise ValueError('existing index does not match this release and cannot be overwritten')


def inspect_index(reference, authfile=None):
    credentials = ['--authfile', authfile] if authfile is not None else ['--no-creds']
    try:
        return command('skopeo', 'inspect', '--raw', *credentials, 'docker://' + reference)
    except subprocess.CalledProcessError as error:
        reason = error.stderr.decode(errors='replace').lower()
        if 'manifest unknown' in reason:
            return None
        raise


def publish():
    repository, version, sha = release_context()
    by_arch = {arch: json.loads(os.environ['DIGESTS_' + arch.upper()]) for arch in ARCHES}
    for images in by_arch.values():
        if set(images) != set(ROLES) or not all(DIGEST.fullmatch(digest) for digest in images.values()):
            raise ValueError('all five tested platform image digests are required')
    authfile = str(Path(os.environ['DOCKER_CONFIG']) / 'config.json')
    release = []
    for role in ROLES:
        name = registry_repository(repository, role)
        tag = name + ':' + registry_tag(version)
        children = {arch: by_arch[arch][role] for arch in ARCHES}
        existing = inspect_index(tag, authfile)
        if existing is not None:
            validate_index(json.loads(existing), children, version, sha)
        release.append((name, tag, children, existing is not None))
    for name, tag, children, exists in release:
        # Check again before a write. The final job is serialized for each version.
        current = inspect_index(tag, authfile)
        if current is not None:
            validate_index(json.loads(current), children, version, sha)
        elif exists:
            raise ValueError(f'existing release tag disappeared: {tag}')
        else:
            labels = image_labels(repository, version, sha)
            args = ['docker', 'buildx', 'imagetools', 'create', '--tag', tag]
            for key, value in labels.items():
                args += ['--annotation', f'index:{key}={value}']
            command(*args, *(name + '@' + children[arch] for arch in ARCHES))
        written = inspect_index(tag, authfile)
        if written is None:
            raise ValueError(f'GHCR did not return the published version: {tag}')
        validate_index(json.loads(written), children, version, sha)
    for _, tag, children, _ in release:
        try:
            raw = inspect_index(tag)
            if raw is None:
                raise ValueError('version tag unavailable anonymously')
            validate_index(json.loads(raw), children, version, sha)
        except (ValueError, subprocess.CalledProcessError) as error:
            raise ValueError(f'{tag} must support anonymous pulls. Set first-time GHCR packages to Public.') from error
        print(f'{tag} -> sha256:{hashlib.sha256(raw).hexdigest()}')


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('plan', 'plan-verification', 'identity', 'verify-shard', 'stage', 'publish'))
    operations = {'plan': plan, 'plan-verification': plan_verification, 'identity': record_identity, 'verify-shard': verify_shard, 'stage': stage, 'publish': publish}
    try:
        operations[parser.parse_args().operation]()
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr.decode(errors='replace').strip() or str(error))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
