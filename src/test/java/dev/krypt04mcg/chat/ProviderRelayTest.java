package dev.krypt04mcg.chat;

import org.junit.jupiter.api.Test;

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
        assertEquals(12_255, dev.krypt04mcg.api.Krypt04McgApi.maxMessageBytes());
        assertEquals(147_423, dev.krypt04mcg.api.Krypt04McgApi.maxRelayMessageBytes());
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
}
