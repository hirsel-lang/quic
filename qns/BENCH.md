# QUIC loopback benchmarks

The QNS binary runs a common Hirsel HQ client against a single server on
loopback UDP 443. Use the same binary as client across server revisions.
The benchmark exercises real UDP, TLS 1.3, loss recovery and file serving.
The results describe these endpoint pairs, including the shared client's
cost. They do not measure transport library throughput in isolation.

## Prepare

Build from the repository root with the shared kit. Run the binary from a
scratch directory with the four directory grants below. Generate a disposable
P-256 identity there. Never use a deployed certificate or key.

```console
hirsel build qns --release --frozen --package-store vendor --set build.root_limit=1073741824 \
  --grant Clock --grant Random --grant Stdout \
  --grant 'Net=UdpBind 0.0.0.0/0 1-65535;UdpSend 127.0.0.1/32 1-65535;UdpSend 193.167.100.100/32 1-65535;UdpBind ::/0 1-65535;UdpSend fd00:cafe:cafe:100::100/128 1-65535' \
  --dir root/www --dir work --dir hq --dir logs -o "$scratch/endpoint"
cd "$scratch"
mkdir -p root/www root/certs work hq logs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout root/certs/priv.key -out root/certs/cert.pem
openssl x509 -in root/certs/cert.pem -outform DER -out hq/cert-0.der
openssl pkcs8 -topk8 -nocrypt -in root/certs/priv.key -outform DER -out hq/key.der
./endpoint fixtures
```

The packaged peers can run without Docker networking. Extract the two
executables with `docker create --network none`, `docker cp` and `docker rm`
using these immutable image references.

| Peer | Image | Path |
| --- | --- | --- |
| Quinn | `stammw/quinn-interop@sha256:5205c84e200ef1a999be602ed6eeec9a216f25ce27d5eac690fa1540ec73f355` | `/h3-quinn/server` |
| quiche | `cloudflare/quiche-qns@sha256:6bc7ff18111401af5a4207eeb1c009ae68a66066e50d395ed86cb1059674f923` | `/quiche/quiche-server` |

Quinn expects absolute paths. Place its executable at `root/server`
and its dynamic loader and libraries at the paths printed by `ldd`
beneath `root/`. Put `quiche-server` in the scratch directory.

## Run

Start a **fresh** `sudo unshare -npf --mount-proc bash` in the scratch
directory for each pair and workload. Confirm the network namespace
contains only a down loopback device before continuing. Use the scratch
owner's numeric UID and GID and two idle physical cores. The commands
below show the choices for one machine.

```console
ip link set lo up
sysctl -qw net.ipv4.ip_unprivileged_port_start=443
pin=$(sha256sum hq/cert-0.der | cut -d' ' -f1)
```

### Preferred-address transfer

For the functional migration check, assign the runner's two `server46`
addresses to loopback **inside the isolated namespace**. Use the QNS server
entry point with its normal file reader and wait for `listening 443` before
starting the client. Substitute the scratch owner's UID and GID.

```console
ip addr add 193.167.100.100/32 dev lo
ip -6 addr add fd00:cafe:cafe:100::100/128 dev lo nodad
setpriv --reuid=1000 --regid=1000 --clear-groups ./endpoint server connectionmigration 1 &
setpriv --reuid=1000 --regid=1000 --clear-groups ./endpoint check-migration "$pin"
```

Both downloads must match the 2 MiB fixture byte for byte. The client also
checks the new destination connection ID, both challenge exchanges, and a
stream FIN from port 4443 on each address family. Exit the namespace after
the check.

### Measurements

For `loss` only, apply the following inside that new namespace before
starting the server. Redirect ingress after segmentation so a drop
selects a datagram even for senders using UDP GSO. A loopback root
qdisc alone can drop whole batches. Record `tc -s qdisc show dev qloss`
after the run.

```console
ethtool -K lo tx-udp-segmentation off gro off
ip link add qloss type ifb
ip link set qloss mtu 65536 up
tc qdisc add dev lo ingress
tc filter add dev lo ingress protocol ip matchall action mirred egress redirect dev qloss
tc qdisc add dev qloss root netem loss 1% seed 91
```

Choose **one** server. For `zerortt`, replace `transfer` with `zerortt`
for Hirsel or Quinn, or add `--early-data` for quiche. Keep qlog off
at the server. Wait for the UDP listener to be ready.

```console
taskset -c 10 setpriv --reuid=1000 --regid=1000 --clear-groups ./endpoint bench-server transfer 1 &
taskset -c 10 env TESTCASE=transfer chroot --userspec=1000:1000 root /server &
taskset -c 10 setpriv --reuid=1000 --regid=1000 --clear-groups ./quiche-server \
  --listen 127.0.0.1:443 --cert root/certs/cert.pem --key root/certs/priv.key \
  --root root/www --no-retry --max-data 4194304 --max-stream-data 1048576 --max-streams-bidi 256 &
```

Client arguments are `bench WORKLOAD PIN WARMUPS REPEATS`. For example,

```console
taskset -c 11 setpriv --reuid=1000 --regid=1000 --clear-groups ./endpoint bench bulk "$pin" 2 9
```

Exit the namespace to discard its server and qdiscs. Remove the disposable
identity after all measurements. Keep JSON Lines from successful invocations
only. Each line verifies every byte after FIN, the connection handle and
the client-initiated bidirectional stream IDs (0, 4, 8, …). Ignore warmups.

| Workload | Measurement |
| --- | --- |
| `parity` | Focused consumer check. Seven distinct responses from empty through 2 MiB + 7, crossing chunk and credit boundaries. Run with 0 warmups and 1 repeat. |
| `bulk` | 8 MiB from the first request enqueue after Connected through FIN. Decimal Gbit/s is 8 × bytes / elapsed_ns. |
| `handshake` | Fresh, serial client handshakes. Divide 10⁹ by mean handshake_ns from connect through Connected. A subsequent verified 1 KiB request confirms service outside this interval. |
| `zerortt` | Each timed connection has its own untimed ticket fetch. Measure from resumed connect through 1 KiB response FIN. Require resumed TLS, accepted early data and a client qlog record of the complete request in a sent 0-RTT packet. |
| `streams` | Queue a 4 MiB transfer followed by seven distinct 1 KiB requests before the next drive. Report per-ID FIN times and time to all eight. Estimate head-of-line delay as stream 4 FIN time minus the same object's solo FIN time in a separate connection immediately before the trial. This includes scheduling and shared congestion. |
| `loss` | Same timing as bulk for 2 MiB with the bidirectional loss setup above. Retain the actual qdisc counters. |

Run profiling separately. Attach `perf stat -e cycles,instructions -p SERVER_PID`
around a fixed count of client trials, read `VmHWM` from the server's status
and count syscalls with a separate `strace -f -c -p SERVER_PID` run. Include
the ticket fetch or solo control when reporting whole-server cycles per trial.
