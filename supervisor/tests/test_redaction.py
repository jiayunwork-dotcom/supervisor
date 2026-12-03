import unittest

from supervisor.medusa.asynchat_25 import find_prefix_at_end
from supervisor.redaction import CAPTURE
from supervisor.redaction import CaptureTokenizer
from supervisor.redaction import MODE
from supervisor.redaction import NORMAL
from supervisor.redaction import PAYLOAD
from supervisor.redaction import Redactor


class CaptureTokenizerTests(unittest.TestCase):
    begin = b'<!--XSUPERVISOR:BEGIN-->'
    end = b'<!--XSUPERVISOR:END-->'

    def _makeOne(self):
        return CaptureTokenizer(self.begin, self.end, find_prefix_at_end)

    def test_single_buffer_with_markers(self):
        t = self._makeOne()
        events = t.feed(b'hello ' + self.begin + b'world' + self.end + b'bye')
        events += t.flush()
        kinds = [e[0] for e in events]
        self.assertEqual(
            kinds, [PAYLOAD, MODE, PAYLOAD, MODE, PAYLOAD])
        payloads = [e[1] for e in events if e[0] == PAYLOAD]
        self.assertEqual(payloads, [b'hello ', b'world', b'bye'])
        self.assertFalse(t.capturemode)

    def test_marker_split_across_reads(self):
        t = self._makeOne()
        first = t.feed(b'abc' + self.begin[:10])
        self.assertEqual(first, [])
        second = t.feed(self.begin[10:] + b'def')
        self.assertIn((MODE, True, None), second)
        self.assertTrue(t.capturemode)
        rest = t.flush()
        self.assertEqual(rest, [(PAYLOAD, b'def', True)])

    def test_partial_marker_at_eof_is_payload(self):
        t = self._makeOne()
        t.feed(b'abc' + self.begin[:8])
        events = t.flush()
        self.assertEqual(
            b''.join(e[1] for e in events if e[0] == PAYLOAD),
            b'abc' + self.begin[:8])
        # no mode switch ever happened
        self.assertFalse(any(e[0] == MODE for e in events))

    def test_unclosed_capture_region(self):
        t = self._makeOne()
        events = t.feed(b'a' + self.begin + b'bc')
        events += t.flush()
        # the region opens but never closes
        self.assertTrue(t.capturemode)
        modes = [e for e in events if e[0] == MODE]
        self.assertEqual(modes, [(MODE, True, None)])
        captured = [e[1] for e in events
                    if e[0] == PAYLOAD and e[2] == CAPTURE]
        self.assertEqual(captured, [b'bc'])


class RedactorTests(unittest.TestCase):
    def _makeOne(self, secrets, on_barrier=None):
        self.emitted = []
        self.barriers = []
        r = Redactor(
            secrets,
            on_emit=lambda data, captured:
                self.emitted.append((data, captured)),
            on_barrier=(on_barrier or
                        (lambda captured: self.barriers.append(captured))))
        return r

    def _data(self):
        return b''.join(d for d, _ in self.emitted)

    def test_masks_complete_secret(self):
        r = self._makeOne([b'secret'])
        r.feed(b'xxsecretxx', False)
        r.flush()
        self.assertEqual(self._data(), b'xx******xx')

    def test_secret_split_across_reads(self):
        r = self._makeOne([b'secret'])
        r.feed(b'xxsec', False)
        r.feed(b'retxx', False)
        r.flush()
        self.assertEqual(self._data(), b'xx******xx')

    def test_overlapping_secrets_masked_once(self):
        r = self._makeOne([b'ab', b'abc'])
        r.feed(b'zabcz', False)
        r.flush()
        self.assertEqual(self._data(), b'z***z')

    def test_multiple_secrets(self):
        r = self._makeOne([b'secret', b'token'])
        r.feed(b'secret and token', False)
        r.flush()
        self.assertEqual(self._data(), b'****** and *****')

    def test_incomplete_secret_not_masked(self):
        r = self._makeOne([b'secret'])
        r.feed(b'value=sec', False)
        r.flush()
        self.assertEqual(self._data(), b'value=sec')

    def test_pending_smaller_than_longest_secret_between_reads(self):
        longest = b'secret123'
        r = self._makeOne([longest, b'ab'])
        r.feed(b'abcdef', False)
        self.assertLess(len(r.pending), len(longest))
        r.feed(b'ghijkl', False)
        self.assertLess(len(r.pending), len(longest))
        r.flush()
        self.assertEqual(r.pending, b'')

    def test_chunk_independence(self):
        secrets = [b'secret', b'token-value']
        stream = b'pre secret middle token-value end'
        results = []
        for chunks in ([stream],
                       [stream[:3], stream[3:9], stream[9:20], stream[20:]],
                       [bytes([b]) for b in stream]):
            r = self._makeOne(secrets)
            for chunk in chunks:
                r.feed(chunk, False)
            r.flush()
            results.append(self._data())
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1], results[2])

    def test_modes_route_to_different_sinks(self):
        r = self._makeOne([b'secret'])
        r.feed(b'a', False)
        r.barrier(True)
        r.feed(b'b', True)
        r.barrier(False)
        r.feed(b'c', False)
        r.flush()
        modes = [c for _, c in self.emitted]
        self.assertEqual(modes, [NORMAL, CAPTURE, NORMAL])
        self.assertEqual(self.barriers, [True, False])

    def test_secret_split_over_barrier(self):
        r = self._makeOne([b'secret'])
        r.feed(b'asec', False)
        r.barrier(True)
        r.feed(b'retb', True)
        r.barrier(False)
        r.feed(b'c', False)
        r.flush()
        # all six secret bytes are masked exactly once across the boundary
        self.assertEqual(self._data(), b'a******bc')
        # barrier(True) is strictly between normal and captured output
        order = []
        for data, captured in self.emitted:
            order.append(('emit', captured))
        # reconstruct interleaving by replaying barrier positions
        self.assertEqual(self.barriers, [True, False])
        normal = b''.join(d for d, c in self.emitted if c == NORMAL)
        captured = b''.join(d for d, c in self.emitted if c == CAPTURE)
        self.assertEqual(normal, b'a***c')
        self.assertEqual(captured, b'***b')

    def test_barrier_fires_before_following_output(self):
        log = []
        r = Redactor([b'secret'],
                     on_emit=lambda d, c: log.append(('emit', c)),
                     on_barrier=lambda c: log.append(('barrier', c)))
        r.feed(b'asec', False)
        r.barrier(True)
        r.feed(b'retb', True)
        r.barrier(False)
        r.feed(b'c', False)
        r.flush()
        b1 = log.index(('barrier', True))
        b2 = log.index(('barrier', False))
        self.assertTrue(all(m == NORMAL for t, m in log[:b1]
                            if t == 'emit'))
        self.assertTrue(all(m == CAPTURE for t, m in log[b1 + 1:b2]
                            if t == 'emit'))
        self.assertTrue(all(m == NORMAL for t, m in log[b2 + 1:]
                            if t == 'emit'))

    def test_flush_releases_all_bytes_and_barriers(self):
        r = self._makeOne([b'ab'])
        r.feed(b'xy', False)
        r.barrier(True)
        r.flush()
        self.assertEqual(r.pending, b'')
        self.assertEqual(r.barriers, [])

    def test_single_byte_secret(self):
        r = self._makeOne([b'x'])
        r.feed(b'axbxc', False)
        r.flush()
        self.assertEqual(self._data(), b'a*b*c')

    def test_repeated_identical_secret(self):
        r = self._makeOne([b'ab'])
        r.feed(b'ababab', False)
        r.flush()
        self.assertEqual(self._data(), b'******')
