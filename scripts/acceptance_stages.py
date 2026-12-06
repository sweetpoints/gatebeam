"""The acceptance stages: the rows scripts/check-system.py runs, and the Go tests each stage selects.

STAGES holds one Stage per row of scripts/check-system.py, in order. Its
calls record what the stage's command runs, as go_test_selection.py defines a
Run and a Build: each `go test` run, each `go test -c` build with its -o path,
and each run of such a binary that the stage's scripts make themselves, other
than a -test.list run. scripts/check-db.sh runs go test with -tags integration.
For the dual-node stage, suites stands in for the binary runs: it holds the
scenarios of each --suite of scripts/check-multinode.sh.

To find the stages that run a package, look in their calls for the package or
a /... pattern that covers it.

scripts/test_stage_coverage.py checks these records against what each stage's
command calls, and that some recorded run selects every tracked test function
that ALLOWLIST does not list.
"""
from typing import Mapping, NamedTuple, Optional, Tuple

from go_test_selection import Build, Run


class Stage(NamedTuple):
    name: str
    budget: int
    command: Tuple[str, ...]
    calls: Tuple
    suites: Optional[Mapping[str, Tuple[str, ...]]] = None


def db(*packages, filter=None):
    """A scripts/check-db.sh run of PACKAGES."""
    return Run(tuple(packages), ('integration',), filter)


def scenarios():
    """The scenarios of each --suite of scripts/check-multinode.sh."""
    runtime = ('TestBothNodesColdStartWithAllControlDependenciesStopped',)
    inventory = ('TestSingleNodeColdStartWithAllControlDependenciesStopped',
                 'TestThreeNodesPublishAndRollWithoutLosingNewRequests',
                 'TestTemporarySecondNodeCarriesTrafficDuringOriginalUpgrade',
                 'TestCapacityLossReattachesGatewayBeforeDrain')
    control = ('TestDualControlFailuresAndQueryCoverage',
               'TestPrivateTLSRotationAndRevocationAcrossRestart',
               'TestFunctionalCanaryRejectsQueryAndArchiveFailures',
               'TestPrivateRolesObtainAndAutomaticallyLoadStandardACME',
               'TestCapsuleEnabledMaintenanceSurvivesEdgeControlRestart',
               'TestWorkerConstructorFailureBlocksReadinessButPreservesLocalQueries')
    upgrade = ('TestExecutorProcessInterruptionAndRejectedVersion', 'TestWholeNodeMaintenanceRetainsOfflineBoot')
    capacity = ('TestSingleNodeMeasuredCapacityWithQueryContention',)
    return {
        'runtime': runtime, 'control': control, 'upgrade': upgrade, 'capacity': capacity,
        'bootstrap': runtime + control + inventory, 'maintenance': upgrade, 'inventory': inventory,
        'all': runtime + control + upgrade + capacity + inventory,
    }


MULTINODE_SUITES = scenarios()
MULTINODE_BINARY = '.work/build/multinode-capabilities'
SUPERVISOR_TEST = '.work/supervisor.test'
RUNTIME = './internal/modules/deployment/application/runtime'
WEB_EDGE = Build('./internal/composition', ('integration', 'native'), '.work/build/web-edge.test')
BROWSER = db('./internal/composition', filter='^TestWebBrowser$')
CAPACITY = (
    Build('./tests/capacity', ('capacity',), '.work/build/capacity.test'),
    *(Run(filter='^%s$' % step, binary='.work/build/capacity.test')
      for step in ('TestRequiredCapacityMetrics', 'TestCapacityPrepare', 'TestCapacityUpload', 'TestLogQueryCapacity')),
)
CORE_PACKAGES = ('./internal/platform/...', './internal/modules/identity/...', './internal/modules/ingress/...',
                 './internal/integration/...', './internal/modules/deployment/...', './internal/modules/notification/...',
                 './tests/architecture', './tests/integration/publication', './tests/integration/events',
                 './tests/integration/roles', './tests/fixtures/deployment')

# A stage's budget bounds its whole command: scripts/check-system.py runs it
# under scripts/bounded-command.py with acceptance_budget.aggregate(budget).
STAGES = (
    Stage('go-and-architecture', 650, ('scripts/check-go.sh',), (
        Run(('./...', './gatebeam-ca/...')),
        Run(('./tests/architecture',)),
    )),
    Stage('contracts', 300, ('scripts/check-system.sh', 'contracts'), (
        Run(('./tests/e2e',)),
        Run(('./tests/architecture',)),
    )),
    Stage('fixed-images', 1650, ('scripts/build-system.sh',), ()),
    Stage('core-transactions', 450, ('scripts/check-db.sh', *CORE_PACKAGES), (db(*CORE_PACKAGES),)),
    Stage('public-client-process-faults', 450, ('scripts/check-pki.sh', 'public-client'), (
        Build(RUNTIME, ('native',), SUPERVISOR_TEST),
        db('./internal/modules/certificates/...', './internal/modules/deployment/infrastructure/cloudflare/...',
           './internal/modules/deployment/infrastructure/nginx/...', './internal/modules/pki/application/acme',
           './tests/integration/edge'),
    )),
    Stage('standard-ca-rotation-restart', 600, ('scripts/check-pki.sh', 'acme'), (
        Build('./tests/integration/pki', ('integration',), '.work/build/pki-native'),
        db('./internal/modules/pki/...', './gatebeam-ca/...'),
        db('./tests/integration/pki'),
    )),
    Stage('owned-dns01', 210, ('scripts/check-dns01.sh',), (
        Build('./tests/integration/dns01', ('integration',), '.work/build/dns01-native'),
        Run(('./tests/integration/dns01',), ('integration',)),
    )),
    Stage('native-edge-supervisor', 450, ('scripts/check-edge.sh', 'supervisor'), (
        Run(('./internal/modules/deployment/domain', RUNTIME, './internal/modules/deployment/infrastructure/filesystem',
             './internal/modules/deployment/infrastructure/nginx')),
        Build(RUNTIME, ('native',), SUPERVISOR_TEST),
        Run(filter='TestNative|TestOfflineOCSPNativeColdRestart|TestOfflineLogRotationPreservesUnarchivedData',
            binary=SUPERVISOR_TEST),
        db('./tests/integration/edge', filter='TestI4|TestEdgeStartsWithoutControlServices'),
    )),
    Stage('archive-query', 420, ('scripts/check-logs.sh',), (
        db('./tests/integration/logquery', './internal/modules/observability/...'),
    )),
    Stage('backup-recovery', 420, ('scripts/check-backup.sh',), (
        db('./internal/modules/backup/...', './tests/integration/backup', './internal/composition'),
    )),
    Stage('compose-runtime', 450, ('scripts/check-compose.sh',), (
        Build('./tests/integration/compose', ('integration',), '.work/build/compose-capabilities'),
        db('./tests/integration/compose', './tests/fixtures/multinode'),
    )),
    Stage('dual-node-runtime-control-upgrade-capacity', 900, (
        'scripts/check-multinode.sh', '--manifest', '.work/artifacts/manifest.json',
        '--nodes', 'tests/fixtures/multinode/config.json', '--budget', 'tests/fixtures/multinode/budget.json',
    ), (
        Build('./tests/integration/multinode', ('integration',), MULTINODE_BINARY),
        # The scenarios run from this build instead when the host is not linux on the image architecture.
        Build('./tests/integration/multinode', ('integration',), '.work/build/multinode-host-tests'),
    ), MULTINODE_SUITES),
    Stage('browser-auth', 450, ('scripts/check-web.sh', 'auth'), (BROWSER,)),
    Stage('browser-ingress', 600, ('scripts/check-web.sh', 'ingress'), (WEB_EDGE, BROWSER)),
    Stage('browser-pki', 600, ('scripts/check-web.sh', 'pki'), (WEB_EDGE, BROWSER)),
    Stage('browser-operations', 750, ('scripts/check-web.sh', 'operations'), (WEB_EDGE, BROWSER)),
    Stage('capacity-100k', 910, ('scripts/check-capacity.sh', 'small'), CAPACITY),
    Stage('capacity-1m', 910, ('scripts/check-capacity.sh', 'million'), CAPACITY),
    Stage('capacity-4096', 610, ('scripts/check-capacity.sh', 'maxobjects'), CAPACITY),
    Stage('capacity-near2gib', 910, ('scripts/check-capacity.sh', 'near'), CAPACITY),
)


def rows():
    """The (name, budget, command) rows that scripts/check-system.py runs."""
    return [(stage.name, stage.budget, list(stage.command)) for stage in STAGES]


def builds(stage):
    """The `go test -c` builds of STAGE."""
    return tuple(call for call in stage.calls if isinstance(call, Build))


def runs(stage, suite=None):
    """The runs of STAGE; for the dual-node stage, the scenario runs of SUITE, 'all' by default.

    scripts/check-db.sh runs each scenario from the scenario binary with -test.run ^SCENARIO$."""
    if stage.suites is not None:
        return tuple(Run(filter='^%s$' % scenario, binary=MULTINODE_BINARY) for scenario in stage.suites[suite or 'all'])
    return tuple(call for call in stage.calls if isinstance(call, Run))


def stage_calls(stage, suite=None):
    """The builds and runs of STAGE, with SUITE as in runs()."""
    return builds(stage) + runs(stage, suite)


# Test functions that no recorded run selects, because only another test
# starts them, each with its reason. scripts/test_stage_coverage.py fails on an
# entry that a run selects or that names no tracked test function.
ALLOWLIST = {
    ('internal/composition', 'TestWebFaultEdge'):
        'In browser-ingress and browser-operations, TestWebBrowser, through webEdge in '
        'internal/composition/web_edge_integration_test.go, starts a container that runs it with '
        '-test.run ^TestWebFaultEdge$ from .work/build/web-edge.test, which scripts/check-web.sh builds.',
    ('tests/integration/multinode', 'TestOwnedExecutorChild'):
        'In the maintenance suite, which the runtime-upgrade shard passes, '
        'TestExecutorProcessInterruptionAndRejectedVersion starts its own test binary with '
        '-test.run=^TestOwnedExecutorChild$ (tests/integration/multinode/upgrade_test.go).',
}
