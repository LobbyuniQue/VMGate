"""Release table must be a lossless, fail-closed transform of the licensed source."""
import ipaddress
from pathlib import Path
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import core
import geodb


class RegionalIndex(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = geodb.compile_csv(ROOT / "data/country.csv")

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.file = Path(work.name) / 'country.vmg'
        self.file.write_bytes(self.data)

    def test_packed_ledger_preserves_all_boundaries(self):
        self.assertLess(len(self.data), 2_000_000)
        self.assertTrue(geodb.verified(self.file))
        index = core.Countries(self.file)
        counts = {4: 0, 6: 0}
        with (ROOT / 'data/country.csv').open(encoding='ascii') as original:
            for row in original:
                start, end, expected = row.rstrip().split(',')
                for value in (start, end):
                    addr = ipaddress.ip_address(value)
                    if index.lookup(addr) != expected:
                        self.fail(f"range boundary differs at {addr}")
                counts[addr.version] += 1
        self.assertEqual(counts, {4:366769, 6:344474})
        self.assertEqual(len(index.country_codes), 251)

    def test_damaged_short_extra_or_wrong_content_never_returns_a_country(self):
        for data in [self.data[:12], self.data[:-1], self.data+b'!', bytes(len(self.data)),
                     zlib.compress(bytes(geodb.RAW_BYTES)), zlib.compress(bytes(geodb.RAW_BYTES+25))]:
            with self.subTest(size=len(data)):
                self.file.write_bytes(data)
                self.assertFalse(geodb.verified(self.file))
                with self.assertRaises(core.Denied):
                    core.Countries(self.file)

    def test_source_digest_checked_before_compilation(self):
        self.file.write_bytes(b"0.0.0.0,255.255.255.255,US\n")
        with self.assertRaises(ValueError):
            geodb.compile_csv(self.file)
