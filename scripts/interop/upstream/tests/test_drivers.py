"""Deterministic tests for the generated upstream driver sources (no Go needed)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import drivers  # noqa: E402


class GoModTests(unittest.TestCase):
    def test_points_replace_at_checkout_with_forward_slashes(self):
        text = drivers.go_mod("C:\\work\\tmp\\upstream\\tsubasa")
        self.assertIn("module tsubasa-interop-driver", text)
        self.assertIn("go 1.27.5", text)
        self.assertIn("require github.com/AFK-in-RL/tsubasa v0.0.0", text)
        self.assertIn("replace github.com/AFK-in-RL/tsubasa => C:/work/tmp/upstream/tsubasa", text)

    def test_accepts_posix_path(self):
        text = drivers.go_mod("/tmp/upstream/tsubasa")
        self.assertIn("replace github.com/AFK-in-RL/tsubasa => /tmp/upstream/tsubasa", text)


class DriverSourceTests(unittest.TestCase):
    def test_driver_names(self):
        self.assertEqual(
            set(drivers.DRIVER_SOURCES),
            {"interop-stream-client", "interop-relay-server", "interop-rawip-client"},
        )

    def test_stream_client_uses_latest_public_api(self):
        source = drivers.STREAM_CLIENT_GO
        for needle in (
            '"github.com/AFK-in-RL/tsubasa/relay"',
            "relay.Client",
            "StreamsAvailable()",
            "DatagramsAvailable()",
            "OpenStream(target)",
            "OpenUDP(target)",
            "Streams: true",
            'flag.Bool("obfs"',
            'flag.String("obfs-prefix"',
            'flag.String("look"',
            'flag.String("look-name"',
            'flag.Int("paths"',
            'flag.Bool("rests"',
            'flag.Duration("idle"',
            "Obfs: obfs, ObfsPrefix: obfsPrefix, Look: look, LookName: lookName, Paths: paths, Rests: rests",
            "cfg.Validate()",
            "relay.NewClient(local, serverAddr, cfg, keepalive)",
            "keepalive = 15 * time.Second",
            "HANDSHAKE start_ms=",
            "PATHS total=%d active=%d active_ids=%s active_sent=%d",
            "REST wait_ms=",
            "REST resumed mode=tcp",
            "phase=%s",
            "HANDSHAKE start_ms=",
            "INTEROP PASS",
            "RESULT mode=tcp",
            "RESULT mode=udp",
            'flag.Bool("udp"',
            'flag.String("transport", "udp"',
            "Transport: transport",
        ):
            self.assertIn(needle, source, needle)

    def test_stream_client_faketcp_uses_the_upstream_transport_switch(self):
        source = drivers.STREAM_CLIENT_GO
        self.assertIn('(*transport != "udp" && *transport != "faketcp")', source)
        self.assertIn('network := "udp4"', source)
        self.assertIn('network, localAddr = "udp", nil', source)
        self.assertIn("Transport: transport", source)

    def test_relay_server_uses_latest_public_api_and_loopback_dial(self):
        source = drivers.RELAY_SERVER_GO
        for needle in (
            '"github.com/AFK-in-RL/tsubasa/relay"',
            "relay.NewServer(",
            "Streams: *streams",
            "Dial: func(ctx context.Context, network, addr string) (net.Conn, error)",
            "dialer.DialContext(ctx, network, addr)",
            "READY udp=%s streams=%v",
            "-streams",
            'flag.String("listen"',
            'flag.String("transport", "udp"',
            "relay.ListenWire(*listen, *transport, false)",
            "Transport: *transport",
        ):
            self.assertIn(needle, source, needle)

    def test_rawip_driver_uses_new_packet_client_and_not_streams(self):
        source = drivers.RAWIP_CLIENT_GO
        for needle in (
            '"github.com/AFK-in-RL/tsubasa/relay"',
            "relay.NewPacketClient(app, []*net.UDPAddr{serverAddr}, cfg, 0)",
            "func (p *packetIO) ReadPacket() ([]byte, error)",
            "func (p *packetIO) WritePacket(b []byte) error",
            "Inner: inner",
            "HANDSHAKE start_ms=",
            "streams=%v datagrams=%v inner=%s",
            "RESULT icmp4=ok",
            "RESULT icmp6=ok",
            "RESULT udp=ok",
            "RESULT udp_responder=ok",
            "READY responder=%s",
            'flag.Bool("udp-responder"',
            'flag.Int("respond-count"',
            'flag.String("client-ip"',
            "INTEROP PASS",
        ):
            self.assertIn(needle, source, needle)

    def test_rawip_driver_keeps_read_and_write_channels_separate(self):
        # A shared channel lets the client's outbound packets race the driver's own probes.
        source = drivers.RAWIP_CLIENT_GO
        self.assertIn("type packetIO struct", source)
        self.assertIn("out    chan []byte // application -> upstream client (ReadPacket)", source)
        self.assertIn("in     chan []byte // upstream client -> application (WritePacket)", source)
        self.assertIn("func (p *packetIO) ReadPacket() ([]byte, error)", source)
        self.assertIn("case b := <-p.out:", source)
        self.assertIn("func (p *packetIO) WritePacket(b []byte) error", source)
        self.assertIn("case p.in <- copyOf:", source)

    def test_drivers_have_no_legacy_protocol_paths(self):
        for name, source in drivers.DRIVER_SOURCES.items():
            lowered = source.lower()
            for legacy in ("tsms", "tslv", "cap l3vpn", "capl3vpn", "private capability"):
                self.assertNotIn(legacy, lowered, (name, legacy))

    def test_drivers_are_not_go_test_or_build_tagged_out(self):
        for source in drivers.DRIVER_SOURCES.values():
            self.assertIn("package main", source)
            self.assertIn("func main()", source)
            self.assertNotIn("//go:build", source)


if __name__ == "__main__":
    unittest.main()
