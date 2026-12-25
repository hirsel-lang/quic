# QUIC receive credit

`Conservation.lean` proves that quic never loses, duplicates or over-issues receive credit. It imports `Credit.lean`, which the compiler extracts from [`credit.hirsel`](../../credit.hirsel). A connection checks arriving data and raises both of its limits only through those functions, so the theorems are about the shipped arithmetic with its `u64` widths and overflow faults.

On every reachable connection, whatever arrives, is read, reset or retired, in any order:

* **Conservation** (`conserved`, `stream_conserved`): credit the peer has left + bytes nobody has read + read bytes not yet returned = the window. This holds for the connection, and for each stream that was not reset.
* **Memory** (`memory_bound`): all streams together never hold more than the connection window.
* **Return** (`credit_returns`, `stream_credit_returns`): less than one share is held back. A share is an eighth of the window, or at most two packets for a window under 16 KiB. On a path where the window is the limit, this is what the peer loses.
* **No deadlock** (`blocked_means_unread`): a peer without connection credit waits only for bytes nobody has read. No read byte is held back from it.
* **Sent credit stays** (`sent_credit_stays`, `never_refused`): no step lowers the connection's limit, and `stream_eq` shows the same for a stream. A peer that keeps to any limit it was ever given is not refused, however late or out of order that update arrived.
* **No faults** (`arithmetic_never_faults`): when arrivals and the advancing read offset plus its window fit the QUIC varint range, arithmetic succeeds and both accepted bytes and the resulting absolute limit are at most 2^62 − 1.

## Broken arithmetic

The last section proves that four broken versions fail the laws the proof uses: data that is not checked, an update that waits for half a window, a limit that ignores unread bytes, and a connection that only returns whole shares. The last one is the deadlock fixed in 1.9.8.

## What is assumed

* The transitions around the arithmetic are written by hand from `stream_rx.hirsel`, `endpoint_streams.hirsel` and `stream.hirsel`: which counters a frame, a read, a reset or a retired stream changes. The extractor does not accept those functions. The tests cover them.
* Finding a stream by its ID, and never opening an ID twice, are not modelled. Frames that are dropped or repeated change no credit.
* Credit returns only if the caller keeps reading and polling, and lost updates are sent again. RFC 9000 limits are absolute, so a repeated update is harmless.
* The Lean kernel, the extractor and its [prelude](https://github.com/hirsel-lang/hirsel/tree/main/tools/lean) are trusted. The file rejects any axiom other than `propext`, `Classical.choice` and `Quot.sound`.

## Run it

`.github/workflows/proofs.yml` runs this proof alongside the TLA+ specs in `proofs/`. To run it locally after changing `credit.hirsel` or a caller of it, from the package root set `HL` to a matching Hirsel source checkout, `HIRSEL` to its compiler and `WORK` to an empty directory, all absolute. Lean's version is in `$HL/tools/lean/lean-toolchain`.

```sh
cp "$HL"/tools/lean/{Hirsel.lean,Store.lean,lean-toolchain} proofs/credit/Conservation.lean "$WORK"
python3 -B - "$PWD/credit.hirsel" > "$WORK/inputs.json" <<'PY'
import json, sys
print(json.dumps({
    "core": {"name": "core", "version": "1"},
    "packages": [
        {"package": {"name": "core", "version": "1"}, "sources": [], "dependencies": []},
        {"package": {"name": "hirsel.ai/quic", "version": "3"}, "sources": [
            {"file": sys.argv[1], "modules": ["quic"], "package_path": "credit.hirsel", "signatures": False}
        ], "dependencies": [{"name": "core", "version": "1"}]}
    ]
}))
PY
cd "$WORK"
"$HIRSEL" lean extract hirsel.ai/quic@3/quic --inputs inputs.json -o Credit.lean -- \
    use_credit credit_share stream_limit connection_limit
for file in Hirsel Store Credit Conservation; do
    LEAN_PATH="$WORK" lean -DwarningAsError=true -o "$file.olean" "$file.lean" || break
done
```
