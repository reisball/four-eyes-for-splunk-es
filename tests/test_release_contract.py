"""Release-facing regressions, separate from synthetic Unicode user-data fixtures."""
import ast
import configparser
import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/four_eyes_for_splunk_es'
VIEWS = APP / 'default/data/ui/views'
# docs/INSTALL.md promises an incremented `[install] build` for static-cache
# invalidation. That promise only holds while the value moves whenever a
# browser-cached asset moves, so the shipped build is pinned together with a
# digest of appserver/static. Raise the build and refresh both constants in the
# same commit; see docs/DEVELOPMENT.md, "Browser asset identities".
STATIC_ASSET_BUILD = '2026122401'
STATIC_ASSET_SHA256 = '4d8a104bffafaa23e9cbee775e8534870b63067d646c1afd3d30a662911ce7a8'


def static_asset_digest():
    digest = hashlib.sha256()
    for path in sorted((APP / 'appserver/static').rglob('*')):
        if path.is_file():
            digest.update(path.relative_to(APP).as_posix().encode('utf-8'))
            digest.update(b'\0')
            digest.update(path.read_bytes())
    return digest.hexdigest()


class ReleaseContractTests(unittest.TestCase):
    def test_workflow_and_content_archives_use_exact_release_identity(self):
        import sys
        sys.path.insert(0, str(APP / 'bin'))
        import four_eyes_dac as dac
        from test_dac import model
        self.assertEqual(dac.CONTENT_APP_ID, 'DA-four_eyes_for_splunk_es')
        self.assertEqual(dac.CONTENT_APP_VERSION, '0.10.3')
        workflow = configparser.RawConfigParser()
        workflow.read(APP / 'default/app.conf')
        for section in ('launcher', 'id'):
            self.assertEqual(workflow[section]['version'], '0.10.3')
        self.assertEqual(workflow['id']['name'], 'four_eyes_for_splunk_es')
        self.assertEqual(workflow['package']['id'], 'four_eyes_for_splunk_es')
        self.assertEqual(workflow['install']['build'], STATIC_ASSET_BUILD)
        spec = importlib.util.spec_from_file_location('identity_bootstrap', ROOT / 'scripts/build_content_app_bootstrap.py')
        bootstrap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bootstrap)
        self.assertEqual(bootstrap.APP_ID, 'DA-four_eyes_for_splunk_es')
        self.assertEqual(bootstrap.VERSION, '0.10.3')
        candidate = dac.build_candidate(model())
        self.assertEqual(candidate['manifest']['content_app_id'], 'DA-four_eyes_for_splunk_es')
        self.assertEqual(candidate['manifest']['content_app_version'], '0.10.3')
        self.assertEqual(candidate['manifest']['schema'], 'four-eyes-content-app-manifest-v2')
        self.assertIn('[Four Eyes - Credential Access - Rule]', candidate['conf'])
        for label, payload in [('bootstrap', bootstrap.archive()), ('export', candidate['artifact'])]:
            with self.subTest(artifact=label), tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
                self.assertEqual({name.split('/')[0] for name in archive.getnames()}, {'DA-four_eyes_for_splunk_es'})
                app_conf = configparser.RawConfigParser()
                app_conf.read_string(archive.extractfile('DA-four_eyes_for_splunk_es/default/app.conf').read().decode())
                self.assertEqual(app_conf['id']['name'], 'DA-four_eyes_for_splunk_es')
                self.assertEqual(app_conf['ui']['label'], 'Four Eyes Detections')
                for section in ('launcher', 'id'):
                    self.assertEqual(app_conf[section]['version'], '0.10.3')

    def test_changed_browser_assets_cannot_ship_under_an_unchanged_install_build(self):
        workflow = configparser.RawConfigParser()
        workflow.read(APP / 'default/app.conf')
        build = workflow['install']['build']
        self.assertRegex(build, r'^[1-9][0-9]*$')
        self.assertEqual(build, STATIC_ASSET_BUILD)
        self.assertEqual(
            static_asset_digest(), STATIC_ASSET_SHA256,
            'Browser assets changed under appserver/static. Raise [install] build in '
            'default/app.conf and update STATIC_ASSET_BUILD and STATIC_ASSET_SHA256 '
            'in the same commit, so a cached session still loads the new JavaScript.',
        )

    def test_visualization_asset_ids_are_exactly_versioned_across_registration_and_views(self):
        # Splunk's asset URL uses the platform build, not our app build. Version
        # the native type/directory identity so older cached JavaScript cannot win.
        retired = {'approval_decision_actions_studio1', 'creator_base_loader_studio1',
                   'creator_kv_editor', 'creator_spl_editor', 'creator_submit', 'search_builder'}
        expected = {name + '_v0103' for name in retired}
        directory = APP / 'appserver/static/visualizations'
        self.assertEqual({path.name for path in directory.iterdir() if path.is_dir()}, expected)
        registered = configparser.RawConfigParser(strict=True)
        registered.read(APP / 'default/visualizations.conf')
        self.assertEqual(set(registered.sections()), expected)
        metadata = configparser.RawConfigParser(strict=True)
        metadata.read_string((APP / 'metadata/default.meta').read_text().replace('[]\n', '[app-default]\n', 1))
        self.assertEqual({section.removeprefix('visualizations/') for section in metadata.sections()
                          if section.startswith('visualizations/')}, expected)
        used = set()
        for path in VIEWS.glob('*.xml'):
            definition = ET.parse(path).getroot().find('definition')
            if definition is None:
                continue
            dashboard = json.loads(definition.text)
            used.update(viz['type'].removeprefix('four_eyes_for_splunk_es.')
                        for viz in dashboard.get('visualizations', {}).values()
                        if viz['type'].startswith('four_eyes_for_splunk_es.'))
        self.assertEqual(used, expected)
        for name in expected:
            with self.subTest(visualization=name):
                self.assertTrue((directory / name / 'visualization.js').is_file())
                self.assertTrue((directory / name / 'config.json').is_file())
        for name in retired:
            self.assertFalse((directory / name).exists())

    def test_collections_commands_capabilities_and_roles_use_only_current_names(self):
        def conf(name):
            parser = configparser.RawConfigParser(strict=True)
            parser.read(APP / 'default' / name)
            return parser
        collections = {'four_eyes_' + suffix for suffix in ('requests', 'events', 'nonces', 'claims', 'control', 'search_drafts')}
        self.assertEqual(set(conf('collections.conf').sections()), collections)
        transforms = conf('transforms.conf')
        self.assertEqual(set(transforms.sections()), collections)
        for name in collections:
            self.assertEqual(transforms[name]['collection'], name)
        commands = conf('commands.conf')
        self.assertEqual(set(commands.sections()), {'foureyes' + suffix for suffix in ('carrier', 'nonce', 'builder', 'action')})
        for suffix in ('carrier', 'nonce', 'builder', 'action'):
            self.assertEqual(commands['foureyes' + suffix]['filename'], 'four_eyes_' + suffix + '.py')
        self.assertGreater(int(conf('app.conf')['install']['build']), 0)
        authorize = conf('authorize.conf')
        capabilities = {'four_eyes_' + suffix for suffix in ('view', 'submit', 'decide', 'operate')}
        roles = {'role_four_eyes_' + suffix for suffix in ('viewer', 'creator', 'reviewer', 'operator')}
        self.assertEqual(set(authorize.sections()), {'capability::' + name for name in capabilities} | roles | {'role_admin', 'role_sc_admin'})
        for role in ('role_admin', 'role_sc_admin'):
            for capability in capabilities:
                self.assertEqual(authorize[role][capability], 'enabled')
        tree = ast.parse((APP / 'bin/four_eyes_runtime.py').read_text())
        assignments = {node.targets[0].id: node.value for node in tree.body if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
        self.assertEqual(ast.literal_eval(assignments['APP']), 'four_eyes_for_splunk_es')
        self.assertEqual(ast.literal_eval(assignments['APP_VERSION']), '0.10.3')
        for constant, suffix in [('REQUESTS', 'requests'), ('EVENTS', 'events'), ('NONCES', 'nonces'), ('CLAIMS', 'claims'), ('CONTROL', 'control'), ('DRAFTS', 'search_drafts')]:
            self.assertEqual(ast.literal_eval(assignments[constant]), 'four_eyes_' + suffix)
        self.assertEqual([node.id for node in assignments['REQUIRED_COLLECTIONS'].elts], ['REQUESTS', 'EVENTS', 'NONCES', 'CLAIMS', 'CONTROL', 'DRAFTS'])

    def test_no_retired_identity_is_shipped_in_app_or_operator_scripts(self):
        # Historical cache-poisoning oracles in tests are deliberately out of scope.
        retired = re.compile(r'(?i)\bdap\b|dap_|dap-|dap\.|dap(?:carrier|nonce|builder|action)|DA-DAP-Detections|Detection Approval|DetectionApproval')
        paths = [p for root in (APP, ROOT / 'scripts') for p in root.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix not in {'.pyc', '.pyo'}]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotRegex(path.relative_to(ROOT).as_posix(), retired)
                self.assertNotRegex(path.read_text(), retired)

    def test_navigation_and_every_shipped_view_have_explicit_role_acls(self):
        shared = {'four_eyes_viewer', 'four_eyes_creator', 'four_eyes_reviewer', 'four_eyes_operator', 'admin', 'sc_admin'}
        expected = {'overview': shared, 'approval_queue': shared, 'audit': shared,
                    'creator': {'four_eyes_creator', 'admin', 'sc_admin'},
                    'spl_workshop': {'four_eyes_creator', 'admin', 'sc_admin'},
                    'operations': {'four_eyes_operator', 'admin', 'sc_admin'},
                    'system_status': {'four_eyes_operator', 'admin', 'sc_admin'}}
        self.assertEqual({p.stem for p in VIEWS.glob('*.xml')}, set(expected))
        nav = ET.parse(APP / 'default/data/ui/nav/default.xml').getroot()
        self.assertEqual({v.attrib['name'] for v in nav.findall('view')}, set(expected) - {'operations'})
        self.assertEqual([v.attrib['name'] for v in nav.findall('view') if v.attrib.get('default') == 'true'], ['overview'])
        metadata = configparser.RawConfigParser(strict=True)
        metadata.read_string((APP / 'metadata/default.meta').read_text().replace('[]\n', '[app-default]\n', 1))
        self.assertEqual({section.removeprefix('views/') for section in metadata.sections() if section.startswith('views/')}, set(expected))
        for view, roles in expected.items():
            with self.subTest(view=view):
                stanza = metadata['views/' + view]
                read, write = re.fullmatch(r'read : \[ (.*?) \], write : \[ (.*?) \]', stanza['access']).groups()
                self.assertEqual(set(read.split(', ')), roles)
                self.assertEqual(set(write.split(', ')), {'admin', 'sc_admin'})
                self.assertEqual(stanza['export'], 'none')

    def test_rest_routes_cannot_collide_with_enabled_legacy_workflow(self):
        restmap = configparser.RawConfigParser()
        restmap.read(APP / 'default/restmap.conf')
        self.assertEqual(len(restmap.sections()), 2)
        routes = {restmap[s]['match'] for s in restmap.sections()}
        self.assertEqual(routes, {'/four_eyes_approval', '/four_eyes_approval_action'})
        self.assertTrue(set(restmap.sections()).isdisjoint({'script:detection_approval', 'script:detection_approval_action'}))
        web = configparser.RawConfigParser()
        web.read(APP / 'default/web.conf')
        self.assertEqual({web[s]['pattern'] for s in web.sections()}, {route.lstrip('/') + '/**' for route in routes})
        methods = {web[s]['pattern']: {m.strip() for m in web[s]['methods'].split(',')} for s in web.sections()}
        self.assertEqual(methods['four_eyes_approval/**'], {'GET', 'POST'})
        self.assertEqual(methods['four_eyes_approval_action/**'], {'POST'})
        for path in APP.rglob('*'):
            if path.is_file() and path.suffix in {'.py', '.js', '.conf'}:
                self.assertNotIn('/four_eyes_for_splunk_es/detection_approval', path.read_text())
        for name in ['four_eyes_carrier.py', 'four_eyes_builder.py', 'four_eyes_nonce.py', 'four_eyes_action.py']:
            self.assertIn('/four_eyes_for_splunk_es/four_eyes_approval', (APP / 'bin' / name).read_text())

    def test_export_and_bootstrap_share_current_english_content_label(self):
        import sys
        sys.path.insert(0, str(APP / 'bin'))
        from four_eyes_dac import CONTENT_APP_ID, CONTENT_APP_LABEL
        self.assertEqual(CONTENT_APP_ID, 'DA-four_eyes_for_splunk_es')
        self.assertEqual(CONTENT_APP_LABEL, 'Four Eyes Detections')
        self.assertIn('label = Four Eyes Detections', (ROOT / 'scripts/build_content_app_bootstrap.py').read_text())
        macros = configparser.RawConfigParser()
        macros.read(APP / 'default/macros.conf')
        self.assertEqual(macros['four_eyes_authentication_filter']['description'], 'Filter CIM-compliant authentication events.')
        self.assertEqual(macros['four_eyes_admin_accounts_filter']['description'], 'Filter administrative or privileged accounts after identity enrichment.')

    def test_packaged_runtime_has_no_german_ui_or_shipped_lab_seed(self):
        # Unicode belongs in user payload fixtures, not translated product copy.
        for path in APP.rglob('*'):
            if not path.is_file() or path.suffix not in {'.py', '.js', '.xml', '.json', '.conf', '.meta'}:
                continue
            with self.subTest(path=path.relative_to(APP)):
                text = path.read_text()
                self.assertNotRegex(text, r'[äöüÄÖÜß]')
                self.assertNotRegex(text, r'(?i)\b(?:demo|dap_demo_creator|dap_demo_reviewer|windows_example_search)\b')
                self.assertNotIn('index=windows', text)
                self.assertNotIn('identity_lookup_expanded', text)
                self.assertNotIn('detection_approval_pilot', text)


if __name__ == '__main__':
    unittest.main()
