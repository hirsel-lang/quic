"""What a failed cell's packet captures prove about whose failure it is.

The simulator captures both of its sides: `left` faces the client, `right` the server. A
packet that is on one side and not on the other was dropped or changed in between. Each
question here answers yes only on positive evidence, so a missing or unreadable capture
leaves the cell failed.
"""
import re
import subprocess

FIELDS = ['frame.time_relative', 'udp.srcport', 'udp.dstport', 'quic.long.packet_type',
          'quic.packet_number', 'quic.frame_type', 'quic.dcid', 'quic.scid', 'udp.payload']
INITIAL, HANDSHAKE = '0', '2'
PING, CRYPTO, CLOSES = 0x01, 0x06, {0x1c, 0x1d}
PORT = '443'


class Datagram:
    def __init__(self, line):
        time, source, destination, types, numbers, frames, dcids, scids, self.payload = line.split('|')
        self.time = float(time)
        self.source, self.destination = source, destination
        # tshark reads the frames of a packet only when its AEAD tag is good.
        self.types, self.numbers = types.split(','), numbers.split(',')
        self.frames = {int(f, 16) for f in frames.split(',') if f}
        self.dcids, self.scids = set(dcids.split(',')), set(scids.split(','))


def datagrams(cell, side):
    command = ['tshark', '-r', '-', '-d', f'udp.port=={PORT},quic', '-Y', f'udp.port=={PORT}',
               '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=a']
    for field in FIELDS:
        command += ['-e', field]
    with open(cell / 'sim' / f'trace_node_{side}.pcap', 'rb') as capture:
        text = subprocess.run(command, stdin=capture, capture_output=True, text=True, check=True).stdout
    return [Datagram(line) for line in text.splitlines()]


def both_sides(cell):
    try:
        return datagrams(cell, 'left'), datagrams(cell, 'right')
    except (OSError, ValueError, subprocess.CalledProcessError):
        return [], []


def text_of(path):
    try:
        return path.read_text(errors='replace')
    except OSError:
        return ''


def server_stopped_answering_initials(cell):
    """True when the client's last handshake idled out although its Initial packets reached the
    server intact: the server lost its ServerHello, then sent only Handshake packets."""
    log = text_of(cell / 'client' / 'client.log').split('\n')
    if [line for line in log if line and line != 'connected'] != ['closed early: idle timeout']:
        return False
    left, right = both_sides(cell)
    offered = [d for d in left if d.destination == PORT and d.types == [INITIAL] and CRYPTO in d.frames]
    if not offered:
        return False
    me = offered[-1].scids
    sent = [d for d in left if d.destination == PORT and d.scids & me]
    if any(HANDSHAKE in d.types or d.frames & CLOSES for d in sent):
        return False
    answers = [d for d in right if d.source == PORT and d.dcids & me]
    initials = [d for d in answers if INITIAL in d.types]
    hellos = [d.payload for d in initials if CRYPTO in d.frames]
    delivered = {d.payload for d in left if d.source == PORT}
    if not hellos or any(hello in delivered for hello in hellos):
        return False
    addressed = sent[0].dcids.union(*(d.scids for d in initials))
    asked = {}
    for d in right:
        if d.destination == PORT and d.scids & me and d.dcids <= addressed and d.types == [INITIAL] \
                and d.frames & {PING, CRYPTO} and d.time > initials[-1].time:
            asked.setdefault(d.numbers[0], d.time)
    times = sorted(asked.values())
    if len(times) < 10 or times[-1] - times[0] < 20:
        return False
    since = [d.types for d in answers if d.time > times[0]]
    return bool(since) and all(types == [HANDSHAKE] * len(types) for types in since)


# A handshake takes two round trips of 30 ms. One still open after this long is stuck, not early.
HANDSHAKE_TIME = 0.25


def rebind_before_confirmation(cell):
    """True when the first rebind cut into a handshake that had only just started: the client
    still sent Initial or Handshake packets from its new port."""
    found = re.search(r'([\d.]+)s:  rebinding: [\d.]+:\d+ -> [\d.]+:(\d+)', text_of(cell / 'output.txt'))
    if not found:
        return False
    rebind, port = float(found[1]), found[2]
    left, right = both_sides(cell)
    started = min((d.time for d in left if d.destination == PORT), default=None)
    if started is None or not rebind - HANDSHAKE_TIME < started <= rebind:
        return False
    return any(d.source == port and d.types[0] in (INITIAL, HANDSHAKE) for d in right)
