import tempfile
import unittest
from pathlib import Path

from dlx.adapters import Source
from dlx.errors import DlxError, FATAL, GONE, LOCAL, TRANSIENT, VERIFICATION
from dlx.selector import Selector
from tests.helpers import make_cfg


def source(host: str, tier: str = "official", explicit: bool = False) -> Source:
    return Source(id=f"x/{host}", url=f"https://{host}/file", host=host, tier=tier, explicit=explicit)


class FallbackSemanticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_strict_only_switches_on_404(self) -> None:
        sel = Selector(make_cfg(self.root), str(self.root / "state"))
        self.assertTrue(sel.allow_fallback(GONE))
        self.assertFalse(sel.allow_fallback(TRANSIENT))
        self.assertFalse(sel.allow_fallback(FATAL))
        self.assertFalse(sel.allow_fallback(VERIFICATION))
        self.assertFalse(sel.allow_fallback("policy"))

    def test_availability_switches_on_any_source_error(self) -> None:
        cfg = make_cfg(self.root, policy__fallback="availability")
        sel = Selector(cfg, str(self.root / "state"))
        self.assertTrue(sel.allow_fallback(GONE))
        self.assertTrue(sel.allow_fallback(TRANSIENT))
        self.assertTrue(sel.allow_fallback(FATAL))
        # verification and local failures never justify a source switch
        self.assertFalse(sel.allow_fallback(VERIFICATION))
        self.assertFalse(sel.allow_fallback(LOCAL))


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_official_only_rejects_partner(self) -> None:
        cfg = make_cfg(self.root, policy__mode="official-only")
        sel = Selector(cfg, str(self.root / "state"))
        with self.assertRaises(DlxError) as ctx:
            sel.ordered([source("mirrors.aliyun.com", tier="partner")])
        self.assertEqual(ctx.exception.kind, "POLICY_DENIED")

    def test_allowlist_is_enforced_for_builtin_sources(self) -> None:
        cfg = make_cfg(self.root, policy__allowed_hosts="pypi.org")
        sel = Selector(cfg, str(self.root / "state"))
        ordered = sel.ordered([source("pypi.org"), source("example.com", tier="partner")])
        self.assertEqual([s.host for s in ordered], ["pypi.org"])

    def test_explicit_user_source_bypasses_allowlist(self) -> None:
        cfg = make_cfg(self.root, policy__allowed_hosts="pypi.org")
        sel = Selector(cfg, str(self.root / "state"))
        ordered = sel.ordered([source("my.internal", tier="community", explicit=True)])
        self.assertEqual(len(ordered), 1)

    def test_pin_forces_one_source(self) -> None:
        cfg = make_cfg(self.root, policy__pin="b.example")
        sel = Selector(cfg, str(self.root / "state"))
        ordered = sel.ordered(
            [source("a.example", explicit=True), source("b.example", explicit=True)]
        )
        self.assertEqual([s.host for s in ordered], ["b.example"])

    def test_pin_missing_is_an_error(self) -> None:
        cfg = make_cfg(self.root, policy__pin="nowhere.example")
        sel = Selector(cfg, str(self.root / "state"))
        with self.assertRaises(DlxError) as ctx:
            sel.ordered([source("a.example", explicit=True)])
        self.assertEqual(ctx.exception.kind, "POLICY_DENIED")

    def test_pin_uses_policy_not_scores(self) -> None:
        cfg = make_cfg(self.root, policy__pin="slow.example")
        sel = Selector(cfg, str(self.root / "state"))
        fast = source("fast.example", explicit=True)
        slow = source("slow.example", explicit=True)
        for _ in range(5):
            sel.record_transfer(fast, 100 * 1024 * 1024)
            sel.record_probe(slow, 5.0, False)
        ordered = sel.ordered([fast, slow])
        self.assertEqual(ordered[0].host, "slow.example")

    def test_hysteresis_keeps_current_source(self) -> None:
        cfg = make_cfg(self.root)
        sel = Selector(cfg, str(self.root / "state"))
        first = source("first.example", explicit=True)
        second = source("second.example", explicit=True)
        first_order = sel.ordered([first, second])
        winner = first_order[0].host
        loser = first_order[1].host
        # A marginal improvement must not flip the ranking.
        sel.record_transfer(next(s for s in (first, second) if s.host == loser), 60 * 1024 * 1024)
        sel.record_probe(next(s for s in (first, second) if s.host == winner), 0.03, True)
        second_order = sel.ordered([first, second])
        self.assertEqual(second_order[0].host, winner)


if __name__ == "__main__":
    unittest.main()
