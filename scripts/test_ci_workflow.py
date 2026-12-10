"""The public acceptance workflow runs the full suite on both GitHub-hosted architectures."""
from acceptance_phases import SHARDS
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WorkflowTests(unittest.TestCase):
    def test_both_native_linux_platforms_execute_full_acceptance(self):
        workflow = (ROOT / '.github/workflows/acceptance.yml').read_text()
        normal = workflow[:workflow.index('  release_amd64:')]
        action = (ROOT / '.github/actions/native-acceptance/action.yml').read_text()
        for required in (
            'pull_request:', 'branches: [main]', 'contents: read',
            'arch: [amd64, arm64]', 'ubuntu-24.04', 'ubuntu-24.04-arm',
            'group: [' + ', '.join(SHARDS) + ']',
            'needs: [release_plan, acceptance]',
            'test "$ACCEPTANCE_RESULT" = success',
            'GATEBEAM_ACCEPTANCE_EXECUTION: native',
            'name: Full acceptance / ${{ matrix.arch }}',
            'uses: ./.github/actions/native-acceptance', 'group: ${{ matrix.group }}',
        ):
            self.assertIn(required, normal)
        self.assertIn('sh scripts/check-system.sh full', action)
        self.assertNotIn('packages: write', normal)

    def test_release_staging_depends_on_both_architectures_and_shards(self):
        workflow = (ROOT / '.github/workflows/acceptance.yml').read_text()
        platform = (ROOT / '.github/workflows/release-platform.yml').read_text()
        self.assertEqual(workflow.count("if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.release_plan.outputs.version != ''"), 2)
        self.assertIn('needs: [release_plan, release_amd64, release_arm64]', workflow)
        self.assertIn('uses: ./.github/actions/native-acceptance', platform)
        self.assertIn('scripts/public_release.py verify-shard', workflow)
        for arch in ('amd64', 'arm64'):
            self.assertIn(f'needs: [release_plan, release_candidate_{arch}, full20]', workflow)
        self.assertIn("github.event_name == 'pull_request') && inputs.mode == 'reference'", platform)
        self.assertIn("if: inputs.mode == 'stage'", platform)
        for unwanted in ('pull_request_target:', 'upload-artifact', 'download-artifact'):
            self.assertNotIn(unwanted, workflow + platform)

    def test_native_dependencies_step_names_no_apt_command(self):
        action = (ROOT / '.github/actions/native-acceptance/action.yml').read_text()
        step = action.split('name: Prepare native acceptance dependencies', 1)[1].split('    - name:', 1)[0]
        self.assertIn('python3 scripts/ci-pull-images.py', step)
        self.assertNotIn('apt-get', step)
        self.assertNotIn('apt ', step)

    def test_host_can_access_bind_mounts_owned_by_fixture_container_users(self):
        action = (ROOT / '.github/actions/native-acceptance/action.yml').read_text()
        start = action.index('name: Run acceptance against local images')
        acceptance = action[start:]
        self.assertIn('sudo --non-interactive', acceptance)
        self.assertIn('GIT_CONFIG_KEY_0=safe.directory', acceptance)
        self.assertIn('GIT_CONFIG_VALUE_0="$PWD"', acceptance)
        self.assertIn('sh scripts/check-system.sh full', acceptance)


if __name__ == '__main__':
    unittest.main()
