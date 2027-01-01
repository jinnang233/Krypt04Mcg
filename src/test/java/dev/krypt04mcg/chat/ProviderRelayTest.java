package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.LocalRelayBridge;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class ProviderRelayTest {
    private final Object connection = new Object();

    private ChatTransport transport() {
        return new ChatTransport(() -> connection, line -> fail("public chat"), new byte[32],
                (s, p) -> fail(), (s, p) -> fail());
    }

    @Test
    void maximumPayloadRoundTripsOnlyOnOptedInRoute() throws Exception {
        var sender = transport();
        var receiver = transport();
        var legacy = transport();
        var received = new ArrayList<byte[]>();
        var lines = new ArrayList<String>();
        sender.setRelay(() -> true, (target, line) -> fail());
        sender.setLargeRelay((target, line) -> {
            assertEquals("Bob", target);
            lines.add(line);
        });
        sender.api().registerRelay(255, (s, p) -> fail());
        receiver.api().registerRelay(255, (s, p) -> {
            assertEquals("Alice", s);
            received.add(p);
        });
        legacy.api().register(255, (s, p) -> fail());
        byte[] bytes = new byte[ChatTransport.MAX_RELAY_MESSAGE_BYTES];
        new Random(17).nextBytes(bytes);
        sender.api().sendRelay(255, "Bob", bytes);
        sender.tick();
        assertTrue(lines.size() > 1);
        for (String line : lines.reversed()) {
            legacy.receiveLargeRelayFragment("Alice", line);
            receiver.receiveLargeRelayFragment("Alice", line);
        }
        assertEquals(1, received.size());
        assertArrayEquals(bytes, received.getFirst());
        receiver.api().receive(255, "Alice", new byte[1]);
        assertEquals(1, received.size());
        assertThrows(IllegalArgumentException.class, () -> sender.api().send(255, new byte[1]));
        assertThrows(IllegalArgumentException.class, () -> sender.api().sendRelay(255, "Bob", new byte[bytes.length + 1]));
        assertThrows(IllegalArgumentException.class, () -> sender.api().sendRelay(255, "bad peer", bytes));
        assertThrows(IllegalArgumentException.class, () -> sender.api().sendRelay(1, "Bob", bytes));
        assertThrows(IllegalArgumentException.class, () -> legacy.api().sendRelay(255, "Bob", bytes));
        assertThrows(IllegalArgumentException.class, () -> sender.api().registerRelay(3, (s, p) -> fail()));
    }

    @Test
    void channelLossNeverFallsBack() throws Exception {
        var sender = transport();
        var available = new AtomicBoolean();
        sender.api().registerRelay(16, (s, p) -> fail());
        sender.setRelay(available::get, (target, line) -> fail());
        sender.setLargeRelay((target, line) -> available.set(false));
        byte[] bytes = new byte[20000];
        assertThrows(IllegalStateException.class, () -> sender.api().sendRelay(16, "Bob", bytes));
        available.set(true);
        sender.api().sendRelay(16, "Bob", bytes);
        assertThrows(IllegalStateException.class, sender::tick);
        sender.tick();
    }

    @Test
    @Timeout(10)
    @DisabledOnOs(OS.WINDOWS)
    void privateSocketHandlesPartialFramesRepliesAndReconnects() throws Exception {
        var sender = transport();
        var receiver = transport();
        var received = new ArrayList<byte[]>();
        receiver.api().registerRelay(16, (s, p) -> received.add(p));
        sender.setRelay(() -> true, (target, line) -> fail());
        sender.setLargeRelay((target, line) -> {
            assertEquals("Bob", target);
            receiver.receiveLargeRelayFragment("Alice", line);
        });
        try (var bridge = new LocalRelayBridge(sender.api(), 16)) {
            var path = bridge.open();
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(path.getParent())));
            var address = UnixDomainSocketAddress.of(path);
            try (var socket = SocketChannel.open(address)) {
                write(socket, new byte[]{3, 0});
                bridge.tick();
                write(socket, new byte[]{0, 0, 2, 'B', 'o', 'b', 0, -1});
                bridge.tick();
                bridge.tick();
                sender.tick();
                assertArrayEquals(new byte[]{0, -1}, received.getFirst());
                sender.api().receiveRelay(16, "Bob", new byte[]{-1, 0});
                bridge.tick();
                bridge.tick();
                var response = ByteBuffer.allocate(12);
                while (response.hasRemaining()) assertTrue(socket.read(response) > 0);
                assertArrayEquals(new byte[]{0, 2, 3, 0, 0, 0, 2, 'B', 'o', 'b', -1, 0}, response.array());
                write(socket, new byte[]{3, 127, -1, -1, -1});
                bridge.tick();
                assertEquals(-1, socket.read(ByteBuffer.allocate(1)));
            }
            try (var socket = SocketChannel.open(address)) {
                write(socket, new byte[]{1, 0, 0, 0, 1, '!', 0});
                for (int i = 0; i < 3; i++) bridge.tick();
                var status = ByteBuffer.allocate(1);
                assertEquals(1, socket.read(status));
                assertEquals(1, status.get(0));
                bridge.close();
                assertFalse(Files.exists(path.getParent()));
                assertEquals(-1, socket.read(status.clear()));
            }
        }
    }

    private static void write(SocketChannel socket, byte[] bytes) throws Exception {
        var buffer = ByteBuffer.wrap(bytes);
        while (buffer.hasRemaining()) socket.write(buffer);
    }
}
