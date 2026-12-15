from io import BytesIO
from unittest.mock import patch
import unittest
import split as s
import numpy as np
import weights


class SplitTests(unittest.TestCase):
    def test_adversarial_ties(self):
        rng = np.random.default_rng(34)
        ids = np.arange(s.GROUPS)
        for turn in range(512):
            scores = rng.integers(0, 1 + turn % 113, size=len(ids)).astype(float)
            rows = [s.validate_rows(s.top(ids[i::2], scores[i::2]), i) for i in range(2)]
            got = s.select(rows)
            want = np.argsort(-scores, kind="stable")[:512]
            np.testing.assert_array_equal(got, want)
            combined = np.concatenate([s.indices(got, i) for i in range(2)])
            self.assertEqual(len(set(combined)), 2051)
            self.assertEqual(list(combined[-3:]), [6144, 6145, 6146])

    def test_extreme_softmax(self):
        rng = np.random.default_rng(37)
        for t in range(128):
            n = 2 + t % 47
            z = rng.normal(size=(16, n)) * (t * 37)
            v = rng.normal(size=(16, n, 256))
            partials = []
            for lane in range(2):
                local = z[:, lane::2]
                peak = local.max(-1, keepdims=True)
                coeff = np.exp(local - peak)
                num = np.einsum("ij,ijk->ik", coeff, v[:, lane::2])
                partials.append(np.concatenate((peak, coeff.sum(-1, keepdims=True), num), -1))
            a = np.exp(z - z.max(-1, keepdims=True))
            expected = np.einsum("ij,ijk->ik", a/a.sum(-1, keepdims=True), v)
            np.testing.assert_allclose(s.merge(partials), expected, atol=1e-12, rtol=1e-12)

    def test_integrity(self):
        rows = s.top(np.arange(0, s.GROUPS, 2), np.ones(s.GROUPS//2))
        wire = s.packet("rank", 0, rows, "binding")
        np.testing.assert_array_equal(s.unpack(wire, "rank", 0, rows.shape, "binding"), rows)
        for value, lane, key in [(wire, 1, "binding"), (wire, 0, "wrong"), ("", 0, "binding"),
                                 (wire[:-4], 0, "binding"), ("x" + wire[1:], 0, "binding")]:
            with self.assertRaises(ValueError):
                s.unpack(value, "rank", lane, rows.shape, key)
        for value in (-2, 1, 2, 1e9, np.nan):
            copy = rows.copy()
            copy[0, 0] = value
            with self.assertRaises(ValueError):
                s.validate_rows(copy, 0)
        for value in (np.nan, np.inf, -np.inf):
            with self.assertRaises(ValueError):
                s.top(np.array([1]), np.array([value]))

    def test_complete_rank_coverage(self):
        parts = [s.top(np.arange(i, s.GROUPS, 2), np.ones(s.GROUPS // 2)) for i in range(2)]
        for invalid in (parts[:1], parts[::-1], parts + parts, [parts[0]] * 2,
                        [parts[0][:-1], parts[1]], [None, parts[1]]):
            with self.assertRaises(ValueError):
                s.select(invalid)
        np.testing.assert_array_equal(s.select(parts), np.arange(s.K))

    def test_all_winners_on_one_lane(self):
        parts = [s.top(np.arange(i, s.GROUPS, 2), np.full(s.GROUPS // 2, i)) for i in range(2)]
        selected = s.select(parts)
        counts = [len(s.indices(selected, i)) for i in range(2)]
        self.assertEqual(counts, [0, 2051])
        idle = s.chunk(None, s.indices(selected, 0), None)
        full = np.ones((16, 258))
        full[:, 0] = -10000.0
        full[:, 1] = 2
        np.testing.assert_array_equal(s.merge([idle, full], counts), np.full((16, 256), 0.5))
        for states, sizes in [([full], counts), ([full, full], counts), ([idle, full], [4, 2047]),
                              ([idle, full], [0, 2048]), ([idle, full], [-4, 2055]),
                              ([idle, full], [False, 2051]), ([idle, full], [0, 0])]:
            with self.assertRaises(ValueError):
                s.merge(states, sizes)

    def test_impossible_per_lane_denominator(self):
        p = np.ones((16, 258))
        p[0, 1] = 5
        with self.assertRaises(ValueError):
            s.merge([p, p], [4, 2047])

    def test_transport(self):
        for start, size in ((-1, 1), (0, 0), (0, 34000001), (weights.LENGTH[32], 1)):
            with self.assertRaises(ValueError):
                weights.part(32, start, size)
        for status, length, url, data in [(200, 2, "https:", b"x"), (206, 1, "https://hf.co/", b"x"),
                                          (206, 2, "http://example.org/", b"xy"),
                                          (206, 2, "https://hf.co/", b"x")]:
            response = BytesIO(data)
            response.status = status
            response.headers = {"Content-Range": f"bytes 0-{length-1}/{weights.LENGTH[32]}"}
            response.geturl = lambda: url
            with patch.object(weights.urllib.request, "urlopen", return_value=response), self.assertRaises(ValueError):
                weights.part(32, 0, 2)

    def test_loss_or_degenerate_weight(self):
        p = np.ones((16, 258))
        for invalid in ([p], [p, p, p], [np.zeros_like(p), p], [p * np.inf, p]):
            with self.assertRaises(ValueError):
                s.merge(invalid)


if __name__ == "__main__":
    unittest.main()
