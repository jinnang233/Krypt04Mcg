package dev.krypt04mcg.socket;

import dev.krypt04mcg.api.Krypt04McgApi;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayDeque;

/** One client-thread-owned, nonblocking Unix socket per Minecraft connection. */
public final class LocalRelayBridge implements AutoCloseable {
    private static final int HEADER = 5;
    private static final int MAX_PENDING = 8;
    private final Krypt04McgApi api;
    private final int id;
    private final ArrayDeque<ByteBuffer> pending = new ArrayDeque<>();
    private final ByteBuffer request = ByteBuffer.allocate(HEADER + 16 + Krypt04McgApi.maxRelayMessageBytes());
    private Path directory;
    private ServerSocketChannel server;
    private SocketChannel client;

    public LocalRelayBridge(Krypt04McgApi api, int id) {
        this.api = api;
        this.id = id;
        api.registerRelay(id, this::receive);
    }

    public Path open() throws IOException {
        close();
        directory = Files.createTempDirectory("k04m-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        try {
            Path path = directory.resolve("relay.sock");
            server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
            server.configureBlocking(false);
            server.bind(UnixDomainSocketAddress.of(path), 1);
            return path;
        } catch (IOException | RuntimeException failure) {
            close();
            throw failure;
        }
    }

    /** Bound work per tick even when the other process never stops writing. */
    public void tick() throws IOException {
        if (server == null) return;
        if (client == null) {
            client = server.accept();
            if (client == null) return;
            client.configureBlocking(false);
            request.clear().limit(HEADER);
        }
        try {
            if (!pending.isEmpty()) {
                client.write(pending.getFirst());
                if (!pending.getFirst().hasRemaining()) pending.removeFirst();
            }
            if (client.read(request) < 0) {
                dropClient();
                return;
            }
            if (request.hasRemaining()) return;
            int nameLength = Byte.toUnsignedInt(request.get(0));
            int size = request.getInt(1);
            if (request.limit() == HEADER) {
                if (nameLength < 1 || nameLength > 16 || size < 1 || size > Krypt04McgApi.maxRelayMessageBytes()) {
                    dropClient();
                    return;
                }
                request.limit(HEADER + nameLength + size);
                return;
            }
            if (pending.size() >= MAX_PENDING) {
                dropClient();
                return;
            }
            String target = new String(request.array(), HEADER, nameLength, StandardCharsets.US_ASCII);
            byte[] message = new byte[size];
            request.flip().position(HEADER + nameLength).get(message);
            request.clear().limit(HEADER);
            try {
                api.sendRelay(id, target, message);
                pending.add(ByteBuffer.wrap(new byte[]{0}));
            } catch (Exception rejected) {
                pending.add(ByteBuffer.wrap(new byte[]{1}));
            }
        } catch (IOException disconnected) {
            dropClient();
        }
    }

    private void receive(String sender, byte[] message) throws IOException {
        if (client == null) return;
        if (pending.size() >= MAX_PENDING) {
            dropClient();
            return;
        }
        byte[] name = sender.getBytes(StandardCharsets.US_ASCII);
        pending.add(ByteBuffer.allocate(1 + HEADER + name.length + message.length)
                .put((byte) 2).put((byte) name.length).putInt(message.length).put(name).put(message).flip());
    }

    private void dropClient() throws IOException {
        pending.clear();
        var previous = client;
        client = null;
        if (previous != null) previous.close();
    }

    @Override
    public void close() throws IOException {
        try (var listener = server) {
            server = null;
            dropClient();
        } finally {
            if (directory != null) {
                Files.deleteIfExists(directory.resolve("relay.sock"));
                Files.deleteIfExists(directory);
                directory = null;
            }
        }
    }
}
