import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import install


class InstallerTests(unittest.TestCase):
    def test_compose_env_round_trip_preserves_existing_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            env = project / '.env'
            original = 'SECRET_KEY=placeholder-without-newline'
            env.write_text(original, encoding='utf-8')
            value, separator = install.set_compose_env(project, ['docker-compose.yml'])
            self.assertTrue(separator)
            self.assertIn('compose.xrust.yaml', env.read_text(encoding='utf-8'))
            install.clear_compose_env(project, value, separator)
            self.assertEqual(env.read_text(encoding='utf-8'), original)

    def test_new_compose_env_removed_on_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            value, separator = install.set_compose_env(project, ['compose.yaml'])
            install.clear_compose_env(project, value, separator)
            self.assertFalse((project / '.env').exists())

    def test_crlf_env_round_trip_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            original = b'NODE_PORT=2222\r\nSECRET_KEY=placeholder\r\n'
            (project / '.env').write_bytes(original)
            value, separator = install.set_compose_env(project, ['compose.yaml'])
            install.clear_compose_env(project, value, separator)
            self.assertEqual((project / '.env').read_bytes(), original)

    def test_changed_env_blocks_automatic_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            value, separator = install.set_compose_env(project, ['compose.yaml'])
            with (project / '.env').open('a', encoding='utf-8') as out:
                out.write('NEW_SETTING=1\n')
            with self.assertRaises(install.InstallError):
                install.clear_compose_env(project, value, separator)

    def preflight_with(self, image, version='Xray 26.11.9 (Xray, Penetrates Everything.)'):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        project = Path(directory.name)
        (project / 'compose.yaml').write_text('services: {}\n', encoding='utf-8')
        responses = [
            json.dumps({'services': {'remnanode': {'image': image}}}),
            'container-id',
            '/usr/local/bin/xray',
            version,
        ]
        with patch.object(install, 'run', side_effect=responses):
            return install.preflight(project)

    def test_preflight_accepts_latest_image_tag(self):
        info = self.preflight_with('remnawave/node:latest')
        self.assertEqual(info['image'], 'remnawave/node:latest')
        self.assertIn('Xray', info['core'])

    def test_preflight_accepts_patch_release_346(self):
        info = self.preflight_with('remnawave/node:3.4.6')
        self.assertEqual(info['image'], 'remnawave/node:3.4.6')

    def test_preflight_refuses_unknown_image_before_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / 'compose.yaml').write_text('services: {}\n', encoding='utf-8')
            for image in ['remnawave/node:4.0.0', 'someone/node:3.4.6', 'remnawave/node:dev']:
                fake = json.dumps({'services': {'remnanode': {'image': image}}})
                with patch.object(install, 'run', return_value=fake):
                    with self.assertRaisesRegex(install.InstallError, '3\\.4'):
                        install.preflight(project)
            self.assertFalse((project / install.OVERRIDE).exists())

    def test_preflight_refuses_unrecognised_core(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / 'compose.yaml').write_text('services: {}\n', encoding='utf-8')
            responses = [
                json.dumps({'services': {'remnanode': {'image': 'remnawave/node:latest'}}}),
                'container-id',
                '/usr/local/bin/xray',
                'some other core',
            ]
            with patch.object(install, 'run', side_effect=responses):
                with self.assertRaisesRegex(install.InstallError, 'не распознано'):
                    install.preflight(project)

    def test_install_confirms_hash_before_executing_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            candidate = project / 'candidate'
            observed = []

            def answer(_prompt):
                observed.append(validate_binary.called)
                return 'нет'

            with patch.object(install.os, 'geteuid', return_value=0, create=True), \
                 patch.object(install, 'preflight', return_value={'image': 'remnawave/node:3.4.6'}), \
                 patch.object(install, 'validate_elf') as static_check, \
                 patch.object(install, 'sha256', return_value='a' * 64), \
                 patch.object(install, 'validate_binary') as validate_binary, \
                 patch('builtins.input', side_effect=answer):
                install.install(project, candidate)
            static_check.assert_called_once_with(candidate)
            validate_binary.assert_not_called()
            self.assertEqual(observed, [False], 'candidate was executed before confirmation')

    def test_embedded_release_key_matches_canonical_public_key(self):
        root = Path(__file__).resolve().parents[1]
        updater = (root / 'deploy' / 'xrust-auto' / 'xrust-updater.sh').read_text(encoding='utf-8')
        marker = "RELEASE_PUBKEY_DEFAULT='"
        start = updater.index(marker) + len(marker)
        embedded = updater[start:updater.index("'\n", start)].strip()
        canonical = (root / 'deploy' / 'xrust-release-pub.pem').read_text(encoding='utf-8').strip()
        self.assertEqual(embedded, canonical)
        self.assertIn('-----BEGIN PUBLIC KEY-----', embedded)
        self.assertIn('openssl dgst -sha256 -verify', updater)

    def test_override_mount_is_read_only(self):
        output = install.render_override(Path('/opt/xrust-xray/hash/xray'))
        self.assertIn('/usr/local/bin/xray:ro', output)

    def test_failed_rollback_restores_managed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / 'node'
            project.mkdir()
            value, separator = install.set_compose_env(project, ['compose.yaml'])
            override = project / install.OVERRIDE
            override.write_text(install.render_override(Path('/tmp/xray')), encoding='utf-8')
            old_env, old_override = (project / '.env').read_bytes(), override.read_bytes()
            (root / 'state.json').write_text(json.dumps({
                'project': str(project), 'compose_file': value, 'env_separator': separator
            }), encoding='utf-8')
            with patch.object(install, 'INSTALL_ROOT', root), \
                 patch.object(install.os, 'geteuid', return_value=0, create=True), \
                 patch('builtins.input', return_value='ОТКАТ'), \
                 patch.object(install, 'compose_check', side_effect=install.InstallError('bad compose')), \
                 patch.object(install, 'restart') as restart:
                with self.assertRaisesRegex(install.InstallError, 'bad compose'):
                    install.rollback(project)
                restart.assert_called_once_with(project)
            self.assertEqual((project / '.env').read_bytes(), old_env)
            self.assertEqual(override.read_bytes(), old_override)

    @unittest.skipUnless(shutil.which('docker'), 'Docker Compose недоступен')
    def test_real_docker_compose_accepts_generated_override(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / 'compose.yaml').write_text(
                'services:\n  remnanode:\n    image: remnawave/node:3.4.3\n', encoding='utf-8')
            (project / install.OVERRIDE).write_text(
                install.render_override(Path('/opt/xrust-xray/hash/xray')), encoding='utf-8')
            proc = subprocess.run(
                ['docker', 'compose', '-f', 'compose.yaml', '-f', install.OVERRIDE,
                 'config', '--format', 'json'], cwd=project, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            volumes = json.loads(proc.stdout)['services']['remnanode']['volumes']
            self.assertTrue(any(v['target'] == '/usr/local/bin/xray' and v['read_only']
                                for v in volumes))


if __name__ == '__main__':
    unittest.main()
