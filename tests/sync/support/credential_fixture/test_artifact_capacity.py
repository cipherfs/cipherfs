"""Explicit large-artifact capacity is isolated from legacy fixture defaults."""
import pathlib
import unittest

from runner import MAX_CHILD_TIMEOUT_S, run_with_fixture
from sigv4_fixture import FixtureError, FixtureLimits, SigV4Fixture, MAX_BODY_SIZE_BYTES


class ArtifactCapacityTests(unittest.TestCase):
    def test_large_capacity_does_not_change_old_default(self):
        ordinary = FixtureLimits()
        self.assertEqual(ordinary.max_objects_count, 4096)
        self.assertEqual(ordinary.max_stored_size_bytes, 128 * 1024 * 1024)
        explicit = FixtureLimits(max_objects_count=16384, max_stored_size_bytes=512 * 1024 * 1024)
        with SigV4Fixture(limits=explicit) as large:
            self.assertEqual(large.stats().objects_count, 0)
            with SigV4Fixture() as small:
                self.assertNotEqual(large.endpoint_url, small.endpoint_url)
                self.assertEqual(small.stats().objects_count, 0)
        self.assertEqual(FixtureLimits(), ordinary)
        self.assertEqual(MAX_BODY_SIZE_BYTES, 32 * 1024 * 1024)

    def test_invalid_capacity_is_rejected_before_service_start(self):
        for objects, size_bytes in [(0, 1), (16385, 1), (1, 0), (1, 512 * 1024 * 1024 + 1), (True, 1)]:
            with self.assertRaises(FixtureError) as result:
                FixtureLimits(max_objects_count=objects, max_stored_size_bytes=size_bytes)
            self.assertEqual(result.exception.code, "invalid_fixture_capacity")
        with self.assertRaises(FixtureError) as result:
            SigV4Fixture(limits=object())
        self.assertEqual(result.exception.code, "invalid_fixture_capacity")

    def test_child_timeout_admits_the_host_matrix_and_no_more(self):
        self.assertEqual(MAX_CHILD_TIMEOUT_S, 10800)
        for timeout_s in (0, MAX_CHILD_TIMEOUT_S + 1):
            with self.assertRaises(FixtureError) as result:
                run_with_fixture(["true"], cwd=pathlib.Path("."), env={}, timeout_s=timeout_s)
            self.assertEqual(result.exception.code, "invalid_child_configuration")
