import unittest

from limiter import TokenBucket


class BucketTests(unittest.TestCase):
    def test_burst_and_refill(self):
        bucket = TokenBucket(2, 2)
        self.assertEqual([bucket.allow(t) for t in (0, 0, 0, 0.25, 0.5)],
                         [True, True, False, False, True])

    def test_capacity(self):
        bucket = TokenBucket(1, 1)
        self.assertTrue(bucket.allow(0))
        self.assertTrue(bucket.allow(60))
        self.assertFalse(bucket.allow(60))

    def test_invalid_input(self):
        for capacity, rate in ((0, 1), (2, -1), (2, float("nan"))):
            with self.assertRaises(ValueError):
                TokenBucket(capacity, rate)
        bucket = TokenBucket(2, 1)
        bucket.allow(4)
        with self.assertRaises(ValueError):
            bucket.allow(3)
