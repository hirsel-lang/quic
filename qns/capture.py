"""What a failed cell's packet captures prove about whose failure it is.

The simulator captures both of its sides: `left` faces the client, `right` the server. A
packet that is on one side and not on the other was dropped or changed in between. Each
question here answers yes only on positive evidence, so a missing or unreadable capture
leaves the cell failed.
"""
import re
import subprocess
import tempfile

FIELDS = ['frame.time_relative', 'ip.src', 'ip.dst', 'udp.srcport', 'udp.dstport', 'quic.long.packet_type',
          'quic.packet_number', 'quic.frame_type', 'quic.dcid', 'quic.scid',
          'quic.ack.largest_acknowledged', 'udp.payload']
INITIAL, HANDSHAKE = '0', '2'
PING, CRYPTO, PATH_CHALLENGE, CLOSES = 0x01, 0x06, 0x1a, {0x1c, 0x1d}
PORT = '443'


class Datagram:
    def __init__(self, line):
        (time, source_ip, destination_ip, self.source, self.destination, types, numbers, frames, dcids,
         scids, acked, self.payload) = line.split('|')
        self.time = float(time)
        self.sender = source_ip, self.source
        self.receiver = destination_ip, self.destination
        # tshark reads the frames of a packet only when its AEAD tag is good.
        self.types, self.numbers = types.split(','), numbers.split(',')
        self.frames = {int(f, 16) for f in frames.split(',') if f}
        self.dcids, self.scids = set(dcids.split(',')), set(scids.split(','))
        self.acked = [int(n) for n in acked.split(',') if n]


def datagrams(cell, side, keys=None):
    command = ['tshark', '-r', '-', '-d', f'udp.port=={PORT},quic', '-Y', f'udp.port=={PORT}',
               '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=a']
    for field in FIELDS:
        command += ['-e', field]
    if keys:
        command += ['-o', f'tls.keylog_file:{keys}']
    with open(cell / 'sim' / f'trace_node_{side}.pcap', 'rb') as capture:
        text = subprocess.run(command, stdin=capture, capture_output=True, text=True, check=True).stdout
    return [Datagram(line) for line in text.splitlines()]


def both_sides(cell, keys=None):
    try:
        return datagrams(cell, 'left', keys), datagrams(cell, 'right', keys)
    except (OSError, ValueError, subprocess.CalledProcessError):
        return [], []


def text_of(path):
    try:
        return path.read_text(errors='replace')
    except OSError:
        return ''


def only_error_is_idle_timeout(cell):
    log = text_of(cell / 'client' / 'client.log').split('\n')
    return [line for line in log if line and line != 'connected'] == ['closed early: idle timeout']


def rebinds(cell):
    lines = re.findall(r'([\d.]+)s:  rebinding: \S+ -> ([\d.]+):(\d+)', text_of(cell / 'output.txt'))
    return [(float(time), (ip, port)) for time, ip, port in lines]


def server_stopped_answering_initials(cell):
    """True when the client's last handshake idled out although its Initial packets reached the
    server intact: the server lost its ServerHello, then sent only Handshake packets."""
    if not only_error_is_idle_timeout(cell):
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


def server_lost_its_only_path_check(cell):
    """True when the transfer idled out because the server's one PATH_CHALLENGE to the client's
    new address was dropped, and it went back to an address that no longer reaches the client."""
    if not only_error_is_idle_timeout(cell):
        return False
    # tshark's AppArmor profile keeps it out of hidden directories, so the key log is copied.
    with tempfile.NamedTemporaryFile(dir='/tmp', suffix='.pcap') as keys:
        keys.write(text_of(cell / 'server' / 'keys.log').encode())
        keys.flush()
        left, right = both_sides(cell, keys.name)
    arrived = [d for d in right if d.destination == PORT]
    moves = rebinds(cell)
    if not arrived or arrived[-1].sender not in [address for _, address in moves]:
        return False
    current = arrived[-1].sender
    checks = [d for d in right if d.source == PORT and d.receiver == current]
    if len(checks) != 1 or PATH_CHALLENGE not in checks[0].frames:
        return False
    check, size = checks[0], len(checks[0].payload) // 2
    delivered = [d for d in left if d.source == PORT]
    if check.payload in {d.payload for d in delivered}:
        return False
    # RFC 9000 §8.1: three times what arrived does not cover a second datagram of that size.
    credit = 3 * sum(len(d.payload) // 2 for d in arrived if d.sender == current)
    if credit >= size or not any(d.source == PORT and d.time > check.time for d in right):
        return False
    sent = [d for d in left if d.destination == PORT]
    if any(not d.frames or d.frames & CLOSES for d in sent):
        return False
    received = [int(d.numbers[0]) for d in delivered if d.types == [''] and d.frames]
    acked = [n for d in sent if d.types == [''] for n in d.acked]
    if not received or not acked or max(received) > max(acked):
        return False
    # The simulator rebinds every 5 s until the client exits, which our 30 s idle timeout decides.
    return moves[-1][0] - sent[-1].time > 25


# A handshake takes two round trips of 30 ms. One still open after this long is stuck, not early.
HANDSHAKE_TIME = 0.25


def rebind_before_confirmation(cell):
    """True when the first rebind cut into a handshake that had only just started: the client
    still sent Initial or Handshake packets from its new port."""
    moves = rebinds(cell)
    if not moves:
        return False
    rebind, address = moves[0]
    left, right = both_sides(cell)
    started = min((d.time for d in left if d.destination == PORT), default=None)
    if started is None or not rebind - HANDSHAKE_TIME < started <= rebind:
        return False
    return any(d.sender == address and d.types[0] in (INITIAL, HANDSHAKE) for d in right)
