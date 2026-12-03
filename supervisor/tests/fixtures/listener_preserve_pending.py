"""Event listener fixture used by the preserve_pending end-to-end test.

The first time the listener is started it accepts one event (sending
READY), then exits without sending a RESULT.  supervisord must treat
that as a rejection and, with preserve_pending=true enabled on the
pool, hand the very same event (same serial/poolserial) to the
restarted listener instead of dropping or duplicating it.  Every later
generation of the listener processes events normally and echoes the
event serial it handled to stderr.
"""

import os
import sys
import time

STATEFILE = os.environ['PRESERVE_PENDING_STATE']


def write_stdout(s):
    sys.stdout.write(s)
    sys.stdout.flush()


def write_stderr(s):
    sys.stderr.write(s)
    sys.stderr.flush()


def main():
    generation = 0
    if os.path.exists(STATEFILE):
        with open(STATEFILE) as f:
            generation = int(f.read().strip() or '0')
    with open(STATEFILE, 'w') as f:
        f.write(str(generation + 1))

    write_stdout('READY\n')
    line = sys.stdin.readline()
    if not line:
        return
    headers = dict(x.split(':', 1) for x in line.split())
    payload = sys.stdin.read(int(headers['len']))

    if generation == 0:
        # exit before acknowledging: supervisord reaps us and must
        # redeliver the same event after we are restarted
        write_stderr('first generation dropping serial %s\n' %
                     headers['serial'])
        sys.exit(1)

    write_stderr('handled serial %s poolserial %s\n' % (
        headers['serial'], headers['poolserial']))
    write_stdout('RESULT 2\nOK')

    # keep processing events so supervisord has a live listener
    while True:
        write_stdout('READY\n')
        line = sys.stdin.readline()
        if not line:
            return
        headers = dict(x.split(':', 1) for x in line.split())
        sys.stdin.read(int(headers['len']))
        write_stderr('handled serial %s poolserial %s\n' % (
            headers['serial'], headers['poolserial']))
        write_stdout('RESULT 2\nOK')
        time.sleep(0.1)


if __name__ == '__main__':
    main()
