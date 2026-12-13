# Patched dependencies

Copies of published crates with the smallest change that fixes a problem, each
marked `PATCHED` in the source. All keep their own licences (MIT, and for
quinn MIT or Apache-2.0). Drop a copy once upstream has the fix.

## h2 0.4.20 (`src/codec/framed_write.rs`, `src/proto/streams/`)

`FramedWrite` held at most one DATA frame above 256 bytes, so every DATA frame
was a write of its own, and a peer answered each with WINDOW_UPDATE and ping.
Frames now queue until 64 KiB wait: DATA payloads as `Bytes` without a copy
(copied into the buffer when the I/O has no vectored writes), PING, PONG and
WINDOW_UPDATE between them, all in one vectored write. Tests:
`framed_write.rs` (`coalesce_tests`, need h2's dev-dependencies).

`FlowControl::grow_window` widens one stream's receive window with a
WINDOW_UPDATE. Lowering SETTINGS_INITIAL_WINDOW_SIZE on a live connection made
Go peers overrun the window (FLOW_CONTROL_ERROR); see `prototype/src/bdp.rs`.

## h3 0.0.8 (`src/frame.rs`)

`poll_next` and `poll_data` read another chunk from QUIC on every call, even
with data still buffered. A busy upload made the buffer grow without bound:
QUIC credit was returned for bytes nobody had consumed, so a client could grow
a server's memory, and each frame header cost time linear in the buffered
chunks. Test: `prototype/src/h3_backpressure_tests.rs`.

## quinn 0.11.12 (`src/connection.rs`)

A transmit carried at most 10 datagrams and the driver yielded after 20, which
capped the send rate of one connection (Hysteria puts everything on one).
`MAX_TRANSMIT_SEGMENTS` is 44 and `MAX_TRANSMIT_DATAGRAMS` 88.

## quinn-proto 0.11.19 (`src/congestion.rs`, `src/connection/`)

`Controller::pacing_window` (by default the window) lets a controller pace at its
own rate while keeping a different amount in flight, as Brutal and BBR need;
quinn derives the pacing rate from the window otherwise. The pacer may keep two
bursts of tokens, so that a late timer does not lose rate.

`Controller::on_packet_sent`, `on_packet_acked`, `on_packet_lost` and
`on_event_end` report which packets of the data space went which way. BBR
(`prototype/src/bbr.rs`) samples bandwidth per packet and cannot do without.

`TransportConfig::transport_parameters_profile` (`src/config/transport.rs`,
`src/transport_parameters.rs`, `src/connection/mod.rs`) allows browser QUIC
Initial fingerprint profiles (`xcommon::quic_fingerprint`) to control transport
parameter values, serialization order, GREASE, `min_ack_delay` omission, and
Initial datagram padding length.
