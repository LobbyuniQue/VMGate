import asyncio
from unittest import IsolatedAsyncioTestCase, mock
from test_strict_core import core, fixture, strict_session


class ProbeSafetyTests(IsolatedAsyncioTestCase):
    async def test_parallel_fixed_probe_never_opens_target_before_exit_check(self):
        session = strict_session()
        dns_started = asyncio.Event()
        async def resolve(s, name):
            self.assertEqual(name, "example.com")
            dns_started.set()
            return ["8.8.8.8"]
        async def rejected(s):
            await asyncio.wait_for(dns_started.wait(), .5)
            raise core.Denied("地区")
        with mock.patch.object(core, "_resolve", side_effect=resolve), \
                mock.patch.object(core, "_verify_exit", side_effect=rejected), \
                mock.patch.object(core, "_probe_target") as final:
            with self.assertRaises(core.ProbeError) as err:
                await core._probe(session)
        self.assertTrue(dns_started.is_set())
        self.assertEqual(err.exception.failed_stage, "exit")
        self.assertIn("地区", str(err.exception))
        final.assert_not_awaited()

    async def test_changed_exit_even_in_same_country_aborts_live_listener(self):
        engine = core.Engine.__new__(core.Engine)
        engine._session = live = core.Session(core.Config.read(fixture()))
        engine._probes = set()
        engine._events = None
        live.exit_marker = "abc"
        live.exit_country = "US"
        live.server = mock.Mock()
        async def change(session):
            session.exit_country = "US"
            session.exit_marker = "def"
            return {"ok":True,"exitCountry":"US","timingsMs":{"total":30}}
        engine._verify = change
        with self.assertRaisesRegex(core.ProbeError, "出口") as err:
            await engine._probe_only(fixture())
        self.assertEqual(err.exception.failed_stage, "exit")
        self.assertTrue(live.closed)
        self.assertIsNone(engine._session)
        self.assertFalse(engine.status()["running"])
