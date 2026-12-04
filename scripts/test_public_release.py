import json
import unittest
from unittest.mock import Mock
from unittest.mock import patch

import public_release
from acceptance_phases import SHARDS, MULTINODE_SHARDS
from ci import ARCHES, ROLES, STAGES
from public_release import release_version, registry_tag, validate_shard, validate_index


class PublicReleaseTests(unittest.TestCase):
    def test_release_requires_an_explicit_increase_in_precedence(self):
        self.assertIsNone(release_version('0.1.0', '0.1.0'))
        self.assertEqual(release_version('0.1.0-rc.9', '0.1.0-rc.10+build.001'), '0.1.0-rc.10+build.001')
        self.assertEqual(release_version('0.1.0-rc.10', '0.1.0'), '0.1.0')
        for before, after in [('1.10.0', '1.9.0'), ('1.0.0', '1.0.0-rc.1'), ('1.0.0+one', '1.0.0+two')]:
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                release_version(before, after)

    def test_registry_tags_preserve_unique_version_identity(self):
        self.assertEqual(registry_tag('1.2.3-rc.1'), '1.2.3-rc.1')
        self.assertEqual(registry_tag('1.2.3-rc.1+build.001'), '1.2.3-rc.1_build.001')
        self.assertLessEqual(len(registry_tag('1.2.3+' + 140 * 'a')), 128)
        self.assertNotEqual(registry_tag('1.2.3+' + 140 * 'a'), registry_tag('1.2.3+' + 140 * 'b'))

    def test_native_shard_requires_all_its_actual_scenarios(self):
        for group, names in SHARDS.items():
            sha = 'a' * 40
            expected = [stage for stage in STAGES if stage in ('fixed-images', *names)]
            receipt = dict(source_commit=sha, source_dirty=False, execution='native',
                           acceptance_policy='native-full20', performance_certification='route-budget-verified',
                           group=group, complete=False, group_complete=True, required_stages=list(STAGES),
                           group_stages=expected, multinode_suite=MULTINODE_SHARDS.get(group),
                           stages=[dict(name=name, exit_code=0) for name in expected])
            validate_shard(receipt, group, sha)
            for invalid in (dict(receipt, source_commit='b'*40), dict(receipt, stages=receipt['stages'][:-1]),
                            dict(receipt, execution='software-emulated-vm'),
                            dict(receipt, multinode_suite='all')):
                with self.subTest(group=group), self.assertRaises(ValueError):
                    validate_shard(invalid, group, sha)

    def test_candidate_must_match_all_digests_platform_and_attempt(self):
        sha = 'a' * 40
        images = dict.fromkeys(ROLES, 'sha256:' + 'd'*64)
        candidate = dict(version='0.2.0', commit=sha, architecture='arm64', run='12', attempt='2', images=images)
        with (patch.dict('os.environ', {'GITHUB_RUN_ID':'12', 'GITHUB_RUN_ATTEMPT':'2'}),
              patch.object(public_release, 'build_identity', return_value=images)):
            with patch.dict('os.environ', {'RELEASE_REFERENCE':json.dumps(candidate)}):
                self.assertEqual(public_release.require_identity('0.2.0', sha, 'arm64'), images)
            for changed in (dict(candidate, attempt='1'), dict(candidate, architecture='amd64'),
                            dict(candidate, images=dict(images, edge='sha256:'+'c'*64))):
                with patch.dict('os.environ', {'RELEASE_REFERENCE':json.dumps(changed)}), self.assertRaises(ValueError):
                    public_release.require_identity('0.2.0', sha, 'arm64')

    def test_index_rejects_conflicting_content_and_platforms(self):
        digest = lambda suffix: 'sha256:' + suffix * 64
        children = {'amd64': digest('a'), 'arm64': digest('b')}
        sha = '1234567890' * 4
        index = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                 'annotations': {'org.opencontainers.image.version': '0.2.0', 'org.opencontainers.image.revision': sha},
                 'manifests': [{'digest': value, 'platform': {'os': 'linux', 'architecture': arch}} for arch, value in children.items()]}
        validate_index(index, children, '0.2.0', sha)
        with self.assertRaises(ValueError):
            validate_index(index, children, '0.2.0', 'f' * 40)
        index['manifests'][1]['digest'] = digest('c')
        with self.assertRaises(ValueError):
            validate_index(index, children, '0.2.0', sha)

    def test_identity_mismatch_prevents_upload(self):
        with (patch.object(public_release, 'release_context', return_value=('owner/gatebeam', '0.2.0', 'a' * 40)),
              patch.dict('os.environ', {'GATEBEAM_TARGET_ARCH':'arm64'}),
              patch.object(public_release, 'require_identity', side_effect=ValueError('image mismatch')),
              patch.object(public_release, 'command') as command):
            with self.assertRaisesRegex(ValueError, 'image mismatch'):
                public_release.stage()
            command.assert_not_called()

    def test_conflicting_version_ref_prevents_all_index_writes(self):
        env = {'DOCKER_CONFIG': '/absent'}
        for arch in ARCHES:
            env['DIGESTS_' + arch.upper()] = json.dumps({role: 'sha256:' + 'a' * 64 for role in ROLES})
        with (patch.dict('os.environ', env),
              patch.object(public_release, 'release_context', return_value=('owner/gatebeam', '0.2.0', 'a' * 40)),
              patch.object(public_release, 'inspect_index', side_effect=[None] * (len(ROLES) - 1) + [b'{}']),
              patch.object(public_release, 'command') as command):
            with self.assertRaisesRegex(ValueError, 'cannot be overwritten'):
                public_release.publish()
            command.assert_not_called()

    def test_existing_matching_indexes_remain_untouched(self):
        version, sha = '0.2.0', 'a' * 40
        children = {'amd64': 'sha256:' + 'a' * 64, 'arm64': 'sha256:' + 'b' * 64}
        env = {'DOCKER_CONFIG': '/absent'}
        for arch, digest in children.items():
            env['DIGESTS_' + arch.upper()] = json.dumps(dict.fromkeys(ROLES, digest))
        index = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                            'annotations': public_release.image_labels('owner/gatebeam', version, sha),
                            'manifests': [{'digest': digest, 'platform': {'os': 'linux', 'architecture': arch}}
                                          for arch, digest in children.items()]}).encode()
        inspect_index = Mock(return_value=index)
        with (patch.dict('os.environ', env),
              patch.object(public_release, 'release_context', return_value=('owner/gatebeam', version, sha)),
              patch.object(public_release, 'inspect_index', inspect_index),
              patch.object(public_release, 'command') as command,
              patch('builtins.print')):
            public_release.publish()
            command.assert_not_called()
        anonymous_reads = [call.args for call in inspect_index.call_args_list if len(call.args) == 1]
        self.assertEqual(len(anonymous_reads), len(ROLES))
