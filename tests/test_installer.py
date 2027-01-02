import functools
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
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


class AutoUpdateTests(unittest.TestCase):
    scripts = Path(__file__).resolve().parents[1] / 'deploy' / 'xrust-auto'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.x = self.root / 'xrust-auto'
        self.data = self.x / 'data'
        self.state = self.data / 'state'
        self.state.mkdir(parents=True)
        extra_path = []
        sha = shutil.which('sha256sum')
        if sha:
            extra_path.append(str(Path(sha).parent))
        path_parts = [str(self.root)] + extra_path + ['/usr/bin', '/bin']
        self.env = dict(PATH=':'.join(path_parts), XRUST_DIR=str(self.data), XRUST_ONCE='1')

    def stub(self, name, body):
        path = self.root / name
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o755)

    def test_only_interrupted_publication_is_recovered_offline(self):
        self.stub('wget', 'exit 1')
        for folder in ('bin', 'trusted'):
            (self.data / folder).mkdir()
        for version in ('v41', 'v42', 'v43', 'v44'):
            binary = self.data / 'bin' / version
            binary.write_text(version)
            binary.chmod(0o755)
            (self.data / 'trusted' / version).write_text(hashlib.sha256(binary.read_bytes()).hexdigest() + '\n')
        (self.state / 'good').write_text('v43\n')
        (self.state / 'prev').write_text('v42\n')
        pending = self.state / 'pending'
        marker = self.data / 'installing'

        def update():
            subprocess.run(['sh', self.scripts / 'xrust-updater.sh'], env=self.env,
                           check=True, capture_output=True, timeout=10)

        update()
        self.assertFalse(pending.exists())
        marker.write_text('v44\n')
        update()
        self.assertEqual(pending.read_text(), 'v44\n')
        self.assertFalse(marker.exists())
        marker.write_text('v41\n')
        update()
        self.assertEqual(pending.read_text(), 'v44\n')
        pending.unlink()
        (self.data / 'bad' / 'v44').touch()
        marker.write_text('v44\n')
        update()
        self.assertFalse(pending.exists())

    def test_apply_reports_failed_or_unconfirmed_update(self):
        apply = self.x / 'xrust-apply.sh'
        shutil.copyfile(self.scripts / apply.name, apply)
        (self.x / 'policy.conf').write_text(
            f'PROJECT_DIR={self.root}\nSERVICE=node\nUPDATER_SERVICE=updater\nCOMPOSE_ARGS=\n')
        self.stub('docker', '''case "$*" in
            'compose ps -a -q '*) echo container ;;
            'inspect '*Running*) echo true ;;
            'inspect '*) if [ -f restarted ]; then echo after; else echo before; fi ;;
            'exec '*) [ "$RESULT" != rejected ] || exit 1 ;;
            'restart '*) touch restarted
                if [ "$RESULT" != timeout ]; then rm "$XRUST_DIR/state/pending"; fi
                if [ "$RESULT" = good ]; then echo v44 > "$XRUST_DIR/state/good"; fi ;;
            *) exit 99 ;;
        esac''')
        for result in ('rejected', 'timeout', 'rollback', 'good'):
            with self.subTest(result=result):
                (self.state / 'pending').write_text('v44\n')
                restarted = self.root / 'restarted'
                restarted.unlink(missing_ok=True)
                proc = subprocess.run(['sh', apply, '--force'], cwd=self.root, timeout=10,
                                      env=dict(self.env, RESULT=result, XRUST_APPLY_WAIT='0'))
                self.assertEqual(proc.returncode, 0 if result == 'good' else 1)
                self.assertEqual(restarted.exists(), result != 'rejected')

    def test_purge_requires_confirmed_unmount(self):
        (self.x / 'policy.conf').write_text('SERVICE=node\n')
        (self.root / 'compose.yml').touch()
        self.stub('docker', '''case "$*" in
            'ps -aq --no-trunc') echo extra ;;
            'ps -aq '*) echo node ;;
            'inspect '*extra) if [ "$RESULT" = external ]; then echo "${XRUST_DIR}/bin"; fi ;;
            'inspect '*)
                [ "$RESULT" != unknown ] || exit 1
                [ -f "$DIR_RECREATED" ] || echo '/opt/xrust-auto/bin' ;;
            'compose up -d node')
                [ "$RESULT" != failed ] || exit 1
                if [ "$RESULT" = detached ] || [ "$RESULT" = external ]; then touch "$DIR_RECREATED"; fi ;;
        esac''')
        for result in ('declined', 'failed', 'still-mounted', 'unknown', 'external', 'detached'):
            with self.subTest(result=result):
                args = ['sh', self.scripts / 'install.sh', '--uninstall', '--dir', self.root, '--yes', '--purge']
                if result != 'declined':
                    args.append('--recreate')
                env = dict(self.env, RESULT=result, DIR_RECREATED=str(self.root / 'recreated'))
                proc = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode == 0, result == 'detached', proc.stderr)
                self.assertEqual(self.x.exists(), result != 'detached')

    def test_default_repo_and_migration_from_mironprivet(self):
        updater_src = (self.scripts / 'xrust-updater.sh').read_text(encoding='utf-8')
        installer_src = (self.scripts / 'installer.in.sh').read_text(encoding='utf-8')
        self.assertIn('REPO=${XRUST_REPO:-xrustnet/xrust}', updater_src)
        self.assertIn('REPO=xrustnet/xrust', installer_src)
        # Runtime migration in xrust-updater.sh
        self.stub('curl', 'echo "$*" >> "$XRUST_DIR/curl.args"; exit 1')
        self.stub('wget', 'echo "$*" >> "$XRUST_DIR/wget.args"; exit 1')
        env = dict(self.env, XRUST_REPO='mironPrivet/xrust')
        proc = subprocess.run(['sh', self.scripts / 'xrust-updater.sh'], env=env,
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('миграция устаревшего репозитория mironPrivet/xrust -> xrustnet/xrust', proc.stdout)
        args_file = self.data / 'curl.args' if (self.data / 'curl.args').exists() else self.data / 'wget.args'
        self.assertIn('https://api.github.com/repos/xrustnet/xrust/releases/latest', args_file.read_text())

    def test_no_auto_update_and_toggle_modes(self):
        (self.root / 'compose.yml').write_text('services:\n  remnanode:\n    image: remnawave/node:3.4.6\n')
        self.stub('docker', '''case "$*" in
            'compose version'|'info'|'image inspect '*) exit 0 ;;
            'ps -a '*) exit 0 ;;
            'run --rm --network none --entrypoint sh '*"readlink"*) echo /usr/local/bin/xray ;;
            'run --rm --network none --entrypoint sh '*"uname -m"*) echo x86_64 ;;
            'run --rm --network none --entrypoint sh '*) exit 0 ;;
            'compose '*'config --format json')
                echo '{"services":{"remnanode":{"image":"remnawave/node:3.4.6"}}}' ;;
            *) exit 0 ;;
        esac''')
        # Dry-run with --no-auto-update should generate one-shot updater override
        proc = subprocess.run(
            ['sh', self.scripts / 'install.sh', '--dir', str(self.root), '--dry-run', '--yes',
             '--no-auto-update', '--repo', 'mironPrivet/xrust'],
            env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('xrustnet/xrust', proc.stdout)
        self.assertIn('"XRUST_ONCE": "1"', proc.stdout)
        self.assertIn('restart: "no"', proc.stdout)
        self.assertIn('condition: service_completed_successfully', proc.stdout)
        self.assertNotIn('healthcheck:', proc.stdout)
        self.assertIn('автообновл.:  отключено', proc.stdout)

        # Dry-run with --enable-auto-update should generate polling updater override
        proc2 = subprocess.run(
            ['sh', self.scripts / 'install.sh', '--dir', str(self.root), '--dry-run', '--yes',
             '--enable-auto-update'],
            env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertIn('restart: always', proc2.stdout)
        self.assertIn('condition: service_healthy', proc2.stdout)
        self.assertIn('healthcheck:', proc2.stdout)
        self.assertNotIn('"XRUST_ONCE"', proc2.stdout)
        self.assertIn('автообновл.:  включено', proc2.stdout)

        # --status reports auto-update state and repo
        (self.x / 'policy.conf').write_text(
            f'PROJECT_DIR={self.root}\nSERVICE=remnanode\nREPO_CONF=mironPrivet/xrust\nAUTO_UPDATE_CONF=0\nMODE=manual\n')
        st = subprocess.run(
            ['sh', self.scripts / 'install.sh', '--status', '--dir', str(self.root)],
            env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(st.returncode, 0, st.stderr)
        self.assertIn('Репозиторий: xrustnet/xrust', st.stdout)
        self.assertIn('Автообновление: отключено', st.stdout)

    def test_hardening_input_validation(self):
        cases = [
            (['--repo', 'bad repo;id'], '--repo'),
            (['--repo', '../evil/repo'], '--repo'),
            (['--repo', 'onlyowner'], '--repo'),
            (['--check-every', 'abc'], '--check-every'),
            (['--check-every', '10'], '--check-every'),
            (['--check-every', '9999999'], '--check-every'),
            (['--pin-tag', '../v1'], '--pin-tag'),
            (['--restart', '25:99'], '--restart'),
            (['--dir', '/tmp/a;rm'], '--dir'),
            (['--compose', 'a.yml;id'], '--compose'),
        ]
        for flags, expected in cases:
            with self.subTest(flags=flags):
                proc = subprocess.run(
                    ['sh', self.scripts / 'install.sh', '--dry-run', '--yes'] + flags,
                    env=self.env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(proc.returncode, 0, f'expected failure for {flags}')
                self.assertIn(expected, proc.stderr)


@unittest.skipUnless(os.environ.get('XRUST_TEST_CANDIDATE'), 'requires an explicit local candidate')
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.binary = Path(os.environ['XRUST_TEST_CANDIDATE']).resolve(strict=True)
        self.digest = install.sha256(self.binary)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_candidate_install_and_rollback(self):
        # Exercise the actual staging and rollback, never a live Docker daemon.
        project = self.root / 'node'
        project.mkdir()
        (project / 'compose.yaml').write_text('services:\n  remnanode:\n    image: remnawave/node:3.4.3\n')
        target = self.root / 'installed' / self.digest / 'xray'
        real_run = install.run

        def local_command(args, **kwargs):
            if args[0] != 'docker':
                return real_run(args, **kwargs)
            if args[1:3] == ['compose', 'ps']:
                return 'fixture'
            if args[1:3] == ['exec', 'fixture']:
                if args[-1] == 'version':
                    return real_run([str(target), 'version'])
                if 'readlink' in args:
                    return '/usr/local/bin/xray'
            raise AssertionError(args)

        with patch.object(install, 'INSTALL_ROOT', self.root / 'installed'), \
             patch.object(install.os, 'geteuid', return_value=0), \
             patch.object(install, 'preflight', return_value={'image': 'fixture', 'files': ['compose.yaml']}), \
             patch.object(install, 'run', side_effect=local_command), \
             patch.object(install, 'compose_check'), patch.object(install, 'restart'), \
             patch('builtins.input', side_effect=['УСТАНОВИТЬ', 'ОТКАТ']):
            install.install(project, self.binary)
            self.assertEqual(install.sha256(target), self.digest)
            self.assertIn(str(target), (project / install.OVERRIDE).read_text())
            install.rollback(project)
            self.assertFalse((project / install.OVERRIDE).exists())
            self.assertFalse((project / '.env').exists())

    def test_signed_update_and_selftest_on_loopback(self):
        deploy = Path(install.__file__).parent / 'deploy'
        updater = deploy / 'xrust-auto/xrust-updater.sh'
        data = self.root / 'data'
        public = self.root / 'public'
        tag = 'v999'
        asset = public / tag / f'xrust-{tag}-linux-x86_64'
        asset.parent.mkdir(parents=True)
        shutil.copyfile(self.binary, asset)
        (public / 'releases').mkdir()
        (public / 'releases/latest').write_text(json.dumps({
            'tag_name': tag, 'assets': [{'name': asset.name, 'size': asset.stat().st_size}]}))
        key, pub = self.root / 'fixture.key', self.root / 'fixture.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-out', key],
                       check=True, capture_output=True, timeout=20)
        subprocess.run(['openssl', 'pkey', '-in', key, '-pubout', '-out', pub], check=True, timeout=5)
        subprocess.run(['sh', deploy / 'sign-xrust-release.sh', '--tag', tag, '--key', key, asset],
                       env={'PATH': os.environ['PATH'], 'XRUST_RELEASE_PUBLIC_KEY': str(pub)},
                       check=True, timeout=10)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=public)
        server = self.enterContext(http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}'
        env = {'PATH': os.environ['PATH'], 'HOME': str(self.root), 'XRUST_DIR': str(data),
               'XRUST_API_BASE': url, 'XRUST_DL_BASE': url, 'XRUST_ONCE': '1',
               'XRUST_RELEASE_PUBKEY_FILE': str(pub)}
        subprocess.run(['sh', updater], env=env, check=True, timeout=30)
        pending = (data / 'state/pending').read_text().strip()
        self.assertEqual(pending, f'{tag}-{self.digest[:12]}')
        self.assertEqual(install.sha256(data / 'bin' / pending), self.digest)
        shutil.copy(os.environ['XRAY'], data / 'stock/xray')
        subprocess.run(['sh', updater, 'selftest'], env=env, check=True, timeout=45)
        self.check_wrapper(data, env, pending, url, (public / 'releases/latest').read_bytes())

        # XRUST_ONCE reports readiness, not acceptance. Check state and the
        # rejection reason, including a release for which no pin is supplied.
        sig = asset.with_name(asset.name + '.sha256.sig')
        sig.unlink()
        for reason in ('нет подписи', 'недействительна'):
            result = subprocess.run(['sh', updater], env=env, check=True, timeout=30,
                                    capture_output=True, text=True)
            self.assertIn(reason, result.stderr + result.stdout)
            self.assertEqual((data / 'state/good').read_text().strip(), pending)
            self.assertFalse((data / 'state/pending').exists())
            self.assertEqual(install.sha256(data / 'bin' / pending), self.digest)
            sig.write_bytes(b'wrong signature')

    def check_wrapper(self, data, env, pending, url, expected):
        # Exercise the production wrapper, not just its markers. No Docker or live node.
        wrapper = Path(install.__file__).parent / 'deploy/xrust-auto/xray-wrapper.sh'
        state = data / 'state'
        api = f'xtls-test-{self.root.name}'
        control = 'REMNAWAVE_API_INBOUND'
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        config = self.root / 'trial.json'
        config.write_text(json.dumps({
            'stats': {}, 'api': {'tag': 'api', 'services': ['StatsService']},
            'inbounds': [{'tag': control, 'protocol': 'tunnel', 'listen': '@' + api},
                         {'protocol': 'socks', 'listen': '127.0.0.1', 'port': port}],
            'outbounds': [{'protocol': 'freedom'}],
            'routing': {'rules': [{'inboundTag': [control], 'outboundTag': 'api'}]},
        }))
        env = dict(env, XTLS_API_SOCKET_PATH=api, XRUST_PROBE_API='5', XRUST_PROBE_OK='2')
        for trial in ('promote', 'rollback'):
            if trial == 'rollback':
                # Digest-valid but fails preflight on a config accepted by stock Xray.
                bad = data / 'bin/v1000'
                bad.write_text('#!/bin/sh\nexit 23\n')
                bad.chmod(0o755)
                (data / 'trusted/v1000').write_text(install.sha256(bad) + '\n')
                (state / 'pending').write_text('v1000\n')
            with socket.socket() as held, subprocess.Popen(['sh', wrapper, '-config', config], env=env) as proc:
                try:
                    deadline = time.monotonic() + 15
                    while (state / 'pending').exists() or not (state / 'running').exists():
                        self.assertIsNone(proc.poll(), trial)
                        self.assertLess(time.monotonic(), deadline, trial)
                        time.sleep(.05)
                    self.assertTrue((state / 'good').exists(), (state / 'last-failure').read_text()
                                    if (state / 'last-failure').exists() else trial)
                    self.assertEqual((state / 'good').read_text().strip(), pending)
                    self.assertEqual((state / 'running').read_text().strip(), str(data / 'bin' / pending))
                    if trial == 'rollback':
                        self.assertTrue((data / 'bad/v1000').exists())
                    result = subprocess.run(['curl', '-q', '-fsS', '--retry', '3', '--retry-connrefused',
                                             '--noproxy', '', '--socks5-hostname', f'127.0.0.1:{port}',
                                             url + '/releases/latest'], capture_output=True, timeout=12, check=True)
                    self.assertEqual(result.stdout, expected)
                    # RemnaNode's s6 kills the wrapper after 3s, even with an active session.
                    held.settimeout(3)
                    held.connect(('127.0.0.1', port))
                    held.sendall(b'\x05\x01\x00')
                    with held.makefile('rb') as reply:
                        self.assertEqual(reply.read(2), b'\x05\x00')
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise
            self.assertEqual(proc.returncode, 0)
            self.assertFalse((state / 'running').exists())


if __name__ == '__main__':
    unittest.main()
