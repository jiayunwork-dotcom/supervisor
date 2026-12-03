"""
Streaming redaction of secret values in child process output.

Secrets are the values of environment variables named in a program's
``redact_env`` option.  Every byte of every complete occurrence of any
secret is replaced with a ``*`` before the output is handed to any log
or event consumer.

The machinery in this module is deliberately independent of the rest of
supervisor: it only deals with byte strings, which makes it possible to
test it without any process or logger fixtures.  The dispatcher wires it
in front of the existing capture tokenizer output paths.
"""

# The two capture modes of a POutputDispatcher.
NORMAL = 0
CAPTURE = 1

# A mode switch event produced by CaptureTokenizer.
MODE = 'mode'
# A payload (ordinary byte string) event produced by CaptureTokenizer.
PAYLOAD = 'payload'


class CaptureTokenizer:
    """Split a raw byte stream into payloads and capture mode switches.

    This preserves the historical capture marker handling of
    ``POutputDispatcher.record_output`` (including the partial-marker
    lookahead based on ``find_prefix_at_end``) while exposing the result
    as a sequence of events instead of logging directly:

    - ``(PAYLOAD, data, captured)``: ordinary output bytes; ``captured``
      says whether they belong to a capture region.
    - ``(MODE, captured, None)``: the capture mode just changed.

    Markers themselves are consumed, never emitted.  Data only ever
    leaves the tokenizer when enough bytes are available to know that it
    is not the prefix of a marker.
    """

    def __init__(self, begin_token, end_token, find_prefix_at_end):
        self.begin_token = begin_token
        self.end_token = end_token
        self.find_prefix_at_end = find_prefix_at_end
        self.buffer = b''
        self.capturemode = False

    def _token(self):
        if self.capturemode:
            return self.end_token
        return self.begin_token

    def feed(self, data):
        self.buffer += data
        events = []
        while True:
            token = self._token()
            # Mirror the old dispatcher: while the buffer is no longer
            # than the token, nothing can be classified yet.
            if len(self.buffer) <= len(token):
                break
            data = self.buffer
            self.buffer = b''
            try:
                before, after = data.split(token, 1)
            except ValueError:
                index = self.find_prefix_at_end(data, token)
                if index:
                    # the trailing bytes may be the start of a marker
                    self.buffer = data[-index:]
                    data = data[:-index]
                if data:
                    events.append((PAYLOAD, data, self.capturemode))
                break
            else:
                if before:
                    events.append((PAYLOAD, before, self.capturemode))
                self.capturemode = not self.capturemode
                events.append((MODE, self.capturemode, None))
                self.buffer = after
                if not after:
                    break
        return events

    def flush(self):
        """Emit everything still buffered.

        At EOF a dangling marker prefix cannot be completed, so it is
        ordinary payload.  The capture mode is left untouched: a capture
        region that never closes stays unclosed and produces no capture
        event.
        """
        events = []
        if self.buffer:
            events.append((PAYLOAD, self.buffer, self.capturemode))
            self.buffer = b''
        return events


class Redactor:
    """Stream-replace occurrences of fixed byte string secrets.

    ``on_emit(data, captured)`` is called with chunks that are known not
    to contain the start of a secret across a read boundary; every byte
    belonging to any complete secret match has already been turned into
    ``*``.  Mode switches registered with :meth:`barrier` fire strictly
    after the output that preceded them and strictly before the output
    that follows them, which is what capture events need in order to
    stay ordered relative to log events.

    Capture markers are not part of the payload stream, so a secret may
    span a mode switch.  The match mask is kept aligned with the retained
    bytes, which lets a secret split over a marker be masked on both
    sides even though the switch callback fires in between.

    Between two calls to :meth:`feed`, the raw payload held back in
    :attr:`pending` is always shorter than the longest secret.
    """

    def __init__(self, secrets, on_emit, on_barrier=None):
        # Keep the longest secret first as a small matching shortcut;
        # correctness does not depend on the order.
        self.secrets = sorted(secrets, key=len, reverse=True)
        self.max_secret = max(len(s) for s in self.secrets)
        self.on_emit = on_emit
        self.on_barrier = on_barrier
        # Raw bytes whose fate may still depend on future reads.
        self.pending = b''
        # One entry per pending byte: NORMAL or CAPTURE.
        self.modes = bytearray()
        # One entry per pending byte: 1 if it belongs to a complete match.
        self.mask = bytearray()
        # Total payload bytes fed in / emitted since construction.
        self.received = 0
        self.released = 0
        # Ordered absolute stream positions at which the capture mode
        # switches, paired with the mode effective after the switch.
        self.barriers = []

    def feed(self, data, captured):
        if not data:
            return
        mode = CAPTURE if captured else NORMAL
        # Bytes retained from earlier reads keep their existing mode and
        # mask entries; only the new bytes are appended.
        self.pending += data
        self.modes.extend([mode] * len(data))
        self.mask.extend([0] * len(data))
        self.received += len(data)
        self._remask()
        self._process()

    def barrier(self, captured):
        """Queue a mode switch at the current end of the payload stream.

        The switch does not fire until every byte preceding it has been
        emitted.  A trailing secret-prefix suffix may be retained across
        the switch so a secret split over a capture marker is still
        detected once the next read completes it; the switch callback is
        delayed until that suffix is resolved, but it always fires before
        the first payload byte that belongs to the new mode is routed out.
        """
        self.barriers.append((self.received, captured))
        self._process()

    def flush(self):
        """Force every retained byte out at EOF.

        A suffix that only matched the *prefix* of a secret can no longer
        be completed, so it is emitted untouched; bytes already recorded
        as part of a complete match stay masked.  Queued barriers fire in
        stream order once their position is reached, including a final
        switch whose position is the very end of the stream.
        """
        self._process(force=True)
        # All payload is now released: any switch still queued sits at or
        # before the end of the stream and becomes due.
        self._fire_due_barriers()

    def _remask(self):
        """Recompute the complete-match mask over all pending bytes.

        Overlapping occurrences (of the same secret or of different
        secrets) are merged so each byte is replaced at most once.
        """
        masked = bytearray(len(self.pending))
        for secret in self.secrets:
            slen = len(secret)
            start = 0
            while True:
                pos = self.pending.find(secret, start)
                if pos < 0:
                    break
                masked[pos:pos + slen] = b'\x01' * slen
                start = pos + 1
        self.mask = masked

    def _retain_length(self):
        """Length of the trailing suffix that may begin a future match.

        This never exceeds ``max_secret - 1`` bytes.
        """
        length = len(self.pending)
        window = min(length, self.max_secret - 1)
        tail = self.pending[length - window:length]
        retain = 0
        for size in range(1, window + 1):
            suffix = tail[window - size:]
            for secret in self.secrets:
                if secret.startswith(suffix):
                    retain = size
                    break
        return retain

    def _process(self, force=False):
        """Emit every byte that can be finalized with the current data.

        When ``force`` is true (EOF), even a trailing secret-prefix suffix
        is emitted because no future read can complete it.  Barriers still
        interleave correctly: the loop stops at each switch position and
        fires the switch before releasing any bytes past it.
        """
        while self.pending:
            length = len(self.pending)
            if force:
                limit = length
            else:
                # Retain any trailing suffix that is the prefix of a
                # secret, even when it is already part of a complete
                # match: the same bytes may also begin a longer secret
                # that a future read completes.  Stored mask bits ensure
                # retained, already-matched bytes stay masked on release.
                retain = self._retain_length()
                limit = length - retain

            if self.barriers:
                # Pending-relative position of the earliest switch.  Bytes
                # at or beyond it cannot leave before the switch fires.
                first = self.barriers[0][0] - self.released
                if first < limit:
                    limit = first

            if limit <= 0:
                if force and self.barriers:
                    # No more bytes precede the switch: fire it and keep
                    # going so later regions can still be flushed.
                    self._fire_due_barriers()
                    continue
                break

            self._drain(limit)
            self._fire_due_barriers()

    def _drain(self, count):
        """Emit the first ``count`` pending bytes using the stored mask."""
        if count <= 0:
            return
        emitted_modes = self.modes[:count]
        out = bytearray(self.pending[:count])
        for i in range(count):
            if self.mask[i]:
                out[i] = 0x2A  # ord('*')
        self.pending = self.pending[count:]
        del self.modes[:count]
        del self.mask[:count]

        # Split the emitted bytes into contiguous mode segments so the
        # dispatcher can route each one through its matching logger.
        start = 0
        for i in range(1, count):
            if emitted_modes[i] != emitted_modes[start]:
                self._emit_segment(bytes(out[start:i]),
                                   bool(emitted_modes[start]))
                start = i
        self._emit_segment(bytes(out[start:count]),
                           bool(emitted_modes[start]))

        self.released += count

    def _fire_due_barriers(self):
        """Fire every switch whose position has now been emitted.

        A switch at stream position ``p`` becomes due once ``released``
        reaches ``p``: all preceding payload has gone out while none of
        the following payload has, preserving the required ordering.
        """
        while self.barriers and self.barriers[0][0] <= self.released:
            _, captured = self.barriers.pop(0)
            if self.on_barrier is not None:
                self.on_barrier(captured)

    def _emit_segment(self, data, captured):
        if data:
            self.on_emit(data, captured)
