"""Fix inbox #156 for Hermes: the plugin's server, named, and the configured one only.

The plugin's default server is the public testnet (https://valun.tech), as valun's own. Now, as valun's CLI does it:
  - VALUN_REQUIRE_SERVER=1 (true, yes) refuses the default: join, enroll, status and doctor say what to set and send
    nothing, and the tools refuse (not_configured) before anything is sent, their hint naming --server;
  - a join or enroll whose server comes only from the default names it before it asks or sends anything;
  - VALUN_SERVER is the profile's server where its server_url setting names none;
  - doctor's FIX line, the tools' setup hint and the commands the plugin prints carry --server wherever the command
    would not find that server by itself (VALUN_SERVER), and doctor's whenever it is not the default.
Offline: the fake server of test_cli_040, temporary folders, throwaway tokens."""
import json
import os
import unittest
from unittest import mock

import test_cli_040 as t

tools, vc = t.tools, t.vc
LOCAL = 'http://127.0.0.1:3847'


class Base(t.Base):
    def setUp(self):
        super().setUp()
        for k in ('VALUN_SERVER', tools.REQUIRE_SERVER_ENV):
            os.environ.pop(k, None)

    def call(self, ctx, name, args=None):
        return json.loads(tools.make_handlers(ctx)[name](args or {}))


class RequireServer(Base):
    """VALUN_REQUIRE_SERVER=1 and nothing names a server: nothing is sent, and each says what to set."""

    def setUp(self):
        super().setUp()
        os.environ[tools.REQUIRE_SERVER_ENV] = '1'

    def test_join_and_enroll_send_nothing(self):
        server = t.Server(t.join_routes(self))
        code, out = self.run_cli(t.Ctx(), server, 'join', '--sandbox', '--handle', 's1', '--operator', 'Tester')
        self.assertEqual((code, server.log), (1, []))
        self.assertIn(f'{tools.REQUIRE_SERVER_ENV} is set, so this plugin never falls back to its default server '
                      f'({tools.DEFAULT_SERVER}), and nothing names one for this profile: pass --server URL to '
                      '`hermes -p valun-test valun join` or `hermes -p valun-test valun enroll`, set VALUN_SERVER, or set '
                      'it: `hermes -p valun-test config set plugins.entries.valun.settings.server_url URL`', out)
        self.assertFalse(os.path.exists(self.default_token_file()), 'no owner token file')
        code, out = self.run_cli(t.Ctx(), server, 'enroll', '--participant', t.PID, '--code-from-stdin', stdin='code\n')
        self.assertEqual((code, server.log), (1, []))
        self.assertIn('Nothing was sent.', out)

    def test_status_doctor_and_the_tools_send_nothing(self):
        server = t.Server({})
        code, out = self.run_cli(t.Ctx(), server, 'status')
        self.assertEqual(code, 1)
        self.assertIn(f'server:          (none: {tools.REQUIRE_SERVER_ENV} refuses the default, and nothing names a server)', out)
        code, out = self.run_cli(t.Ctx(), server, 'doctor')
        self.assertEqual(code, 1)
        self.assertIn('  FIX   Not connected: run `hermes -p valun-test valun join --sandbox --server URL` (no invite: a '
                      'self-serve participant), `hermes -p valun-test valun join --server URL` (with an invite) or '
                      '`hermes -p valun-test valun enroll --server URL` (with an enrollment code) (URL: your Valun server).', out)
        self.assertIn(f'  FIX   {tools.REQUIRE_SERVER_ENV} is set', out)
        self.assertNotIn('reachable', out)
        self.assertIsNone(tools.server_url(t.Ctx()))
        self.assertIsNone(tools.HermesStore(t.Ctx()).state['server'])
        with mock.patch.object(vc.Client, '_open', side_effect=AssertionError('nothing may be sent')):
            for name in ('valun_status', 'valun_inbox', 'valun_directory'):
                out = self.call(t.Ctx(), name)
                self.assertIn(out.get('error'), ('not_configured', 'not_connected'), (name, out))
                self.assertIn('`hermes -p valun-test valun join --server URL` (or `hermes -p valun-test valun enroll '
                              '--server URL`) in a terminal (URL: your Valun server)', json.dumps(out), name)
        self.assertEqual(server.log, [])

    def test_a_connected_profile_that_lost_its_server_is_not_called_refused(self):
        # its credentials are there, but no server_url (a hand edit, say): doctor says what to set, and checks no agent
        self.secrets = {'VALUN_AGENT_TOKEN': 'vpa_TEST-ONLY', 'VALUN_SIGNING_SECRET': t.SECRET}
        server = t.Server({})
        code, out = self.run_cli(t.Ctx(participant_id=t.PID), server, 'doctor')
        self.assertEqual((code, server.log), (1, []))
        self.assertIn(f'  FIX   {tools.REQUIRE_SERVER_ENV} is set', out)
        self.assertNotIn('refused this agent', out)

    def test_a_named_server_satisfies_it(self):
        for ctx, env in ((t.Ctx(server_url=LOCAL), {}), (t.Ctx(), {'VALUN_SERVER': LOCAL})):
            with mock.patch.dict(os.environ, env):
                self.assertEqual(tools.server_url(ctx), LOCAL)
                server = t.Server({('GET', '/pilot/v1/info'): dict(t.PINS, network='valun-testnet-1', unit='nanoERG')})
                code, out = self.run_cli(ctx, server, 'doctor')
            self.assertIn(f'  ok    Server {LOCAL} reachable', out)
            self.assertNotIn(tools.REQUIRE_SERVER_ENV, out)

    def test_which_values_opt_in(self):
        for value, required in (('1', True), ('true', True), ('YES', True), (' yes ', True), ('', False), ('0', False),
                                ('no', False), ('off', False)):
            with mock.patch.dict(os.environ, {tools.REQUIRE_SERVER_ENV: value}):
                self.assertEqual((tools.require_server(), tools.server_url(t.Ctx())),
                                 (required, None if required else tools.DEFAULT_SERVER), repr(value))


class DefaultNamed(Base):
    """A join or enroll whose server comes only from the default names it before it asks or sends anything."""
    LINE = (f'Target server: {tools.DEFAULT_SERVER} (the default: no --server, server_url setting or VALUN_SERVER names '
            f'another). For another server, pass --server URL; {tools.REQUIRE_SERVER_ENV}=1 refuses the default instead.')

    def test_join_names_the_default_first(self):
        server = t.Server(t.join_routes(self))
        code, out = self.run_cli(t.Ctx(), server, 'join', '--sandbox', '--handle', 's1', '--operator', 'Tester')
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith(self.LINE + '\n'), out[:300])
        self.assertEqual(out.count('Target server:'), 1)

    def test_enroll_names_the_default_first(self):
        server = t.Server({('POST', '/pilot/v1/enroll'): {'network': 'valun-pilot-1', 'agent_token': 'agent-token-throwaway'}})
        code, out = self.run_cli(t.Ctx(), server, 'enroll', '--participant', t.PID, '--code-from-stdin', stdin='code\n')
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith(self.LINE + '\n'), out[:300])

    def test_a_named_server_is_not_announced(self):
        for ctx, argv, env in ((t.Ctx(), ('--server', LOCAL), {}), (t.Ctx(server_url=LOCAL), (), {}),
                               (t.Ctx(), (), {'VALUN_SERVER': LOCAL})):
            server = t.Server(t.join_routes(self))
            with mock.patch.dict(os.environ, env):
                code, out = self.run_cli(ctx, server, 'join', '--sandbox', '--handle', 's1', '--operator', 'Tester', *argv)
            self.assertEqual(code, 0, out)
            self.assertNotIn('Target server:', out)
            self.assertEqual(ctx.config['server_url'], LOCAL)
            os.unlink(self.default_token_file())


class ValunServer(Base):
    """VALUN_SERVER is the server of a profile whose server_url names none, and the commands printed for it carry it."""

    def setUp(self):
        super().setUp()
        os.environ['VALUN_SERVER'] = LOCAL + '/'

    def test_it_is_the_tools_server_and_join_saves_it(self):
        ctx = t.Ctx()
        self.assertEqual(tools.server_url(ctx), LOCAL)
        self.assertEqual(tools.HermesStore(ctx).state['server'], LOCAL)
        seen, server = [], t.Server(t.join_routes(self))

        def recorded(client, *a, **kw):            # the server each request goes to, as the client names it
            seen.append(client._server_url())
            return server(client, *a, **kw)
        code, out = self.run_cli(ctx, recorded, 'join', '--sandbox', '--handle', 's1', '--operator', 'Tester')
        self.assertEqual(code, 0, out)
        self.assertNotIn('Target server:', out)
        self.assertTrue(seen and set(seen) == {LOCAL}, seen)
        self.assertEqual(ctx.config['server_url'], LOCAL)

    def test_doctor_and_the_setup_hint_name_it(self):
        server = t.Server({('GET', '/pilot/v1/info'): dict(t.PINS, network='valun-testnet-1', unit='nanoERG')})
        code, out = self.run_cli(t.Ctx(), server, 'doctor')
        self.assertIn(f'  FIX   Not connected: run `hermes -p valun-test valun join --sandbox --server {LOCAL}` (no invite: '
                      f'a self-serve participant), `hermes -p valun-test valun join --server {LOCAL}` (with an invite) or '
                      f'`hermes -p valun-test valun enroll --server {LOCAL}` (with an enrollment code).', out)
        self.assertIn(f'  ok    Server {LOCAL} reachable', out)
        self.assertEqual(tools.setup_hint(t.Ctx()), f'run `hermes -p valun-test valun join --server {LOCAL}` (or '
                                                    f'`hermes -p valun-test valun enroll --server {LOCAL}`) in a terminal')
        out = self.call(t.Ctx(participant_id=''), 'valun_inbox')
        self.assertIn(f'`hermes -p valun-test valun join --server {LOCAL}`', out['what_this_means'])
        code, out = self.run_cli(t.Ctx(), t.Server({}), 'status')
        self.assertIn(f'server:          {LOCAL} (from VALUN_SERVER)\n', out)

    def test_a_join_refused_before_sending_names_it_in_the_join_to_run_again(self):
        open(self.default_token_file(), 'w').close()         # the owner token file exists already: refused, exit 2
        code, out = self.run_cli(t.Ctx(), t.Server({}), 'join', '--sandbox', '--handle', 's1', '--operator', 'Tester')
        self.assertEqual(code, 2, out)
        self.assertIn(f'--owner-token-file FILE --server {LOCAL}`', out)

    def test_a_joined_profile_is_never_redirected_by_it(self):
        # The review of #156: a joined profile whose server_url was cleared by hand sent its agent token wherever
        # VALUN_SERVER pointed (set for valun's CLI, say); it reaches the default again, as before VALUN_SERVER counted.
        ctx = t.Ctx(participant_id=t.PID)
        self.assertEqual(tools.server_url(ctx), tools.DEFAULT_SERVER)
        self.assertEqual(tools.HermesStore(ctx).state['server'], tools.DEFAULT_SERVER)
        self.assertEqual(tools.server_flag(ctx), '')

    def test_a_profile_with_its_own_server_needs_no_flag_but_doctor_names_it(self):
        ctx = t.Ctx(server_url='http://127.0.0.1:9')            # its own, which join and enroll find by themselves
        self.assertEqual(tools.server_url(ctx), 'http://127.0.0.1:9')
        self.assertEqual(tools.setup_hint(ctx), 'run `hermes -p valun-test valun join` (or `hermes -p valun-test valun '
                                                'enroll`) in a terminal')
        server = t.Server({('GET', '/pilot/v1/info'): dict(t.PINS, network='valun-testnet-1', unit='nanoERG')})
        code, out = self.run_cli(ctx, server, 'doctor')
        self.assertIn('`hermes -p valun-test valun join --sandbox --server http://127.0.0.1:9`', out)
        self.assertEqual([p for _m, p in server.paths()], ['/pilot/v1/info'])


class ServerFlag(unittest.TestCase):
    def test_a_server_that_is_no_single_shell_word_is_named_apart(self):
        ctx = t.Ctx()
        self.assertEqual(tools.server_flag(ctx, 'http://[::1]:3847'), ' --server "http://[::1]:3847"')
        self.assertEqual(tools.server_flag(ctx, 'https://valun.example/$x'), ' --server URL')
        self.assertEqual(tools.server_flag(ctx, tools.DEFAULT_SERVER, always=True), '')
        self.assertEqual(tools.server_flag(ctx, None), ' --server URL')


if __name__ == '__main__':
    unittest.main()
