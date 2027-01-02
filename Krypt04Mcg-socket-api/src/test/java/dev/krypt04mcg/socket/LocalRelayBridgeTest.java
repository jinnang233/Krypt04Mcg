package dev.krypt04mcg.socket;

import dev.krypt04mcg.api.Krypt04McgApi;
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

import static org.junit.jupiter.api.Assertions.*;

class LocalRelayBridgeTest {
    @Test
    @Timeout(10)
    @DisabledOnOs(OS.WINDOWS)
    void privateSocketHandlesPartialFramesRepliesAndReconnects() throws Exception {
        var received = new ArrayList<byte[]>();
        var api = new Krypt04McgApi((i, p) -> fail(), (s, p) -> fail(), (s, p) -> fail(),
                (id, target, message) -> {
                    assertEquals(16, id);
                    if (!target.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException();
                    assertEquals("Bob", target);
                    received.add(message);
                });
        try (var bridge = new LocalRelayBridge(api, 16)) {
            var path = bridge.open();
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(path.getParent())));
            var address = UnixDomainSocketAddress.of(path);
            try (var socket = SocketChannel.open(address)) {
                write(socket, new byte[]{3, 0});
                bridge.tick();
                write(socket, new byte[]{0, 0, 2, 'B', 'o', 'b', 0, -1});
                bridge.tick();
                bridge.tick();
                assertArrayEquals(new byte[]{0, -1}, received.getFirst());
                api.receiveRelay(16, "Bob", new byte[]{-1, 0});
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
