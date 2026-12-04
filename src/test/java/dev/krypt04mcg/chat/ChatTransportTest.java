package dev.krypt04mcg.chat;

import dev.krypt04mcg.fragment.FragmentReassembler;
import dev.krypt04mcg.fragment.FragmentService;
import dev.krypt04mcg.util.Base64Url;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ChatTransportTest {
    @Test
    void sendsOpaqueFragmentsAndDispatchesWithoutInterpretingExternalPayload() throws Exception {
        AtomicLong clock = new AtomicLong();
        var wire = new ArrayList<String>();
        var delivered = new ArrayList<byte[]>();
        byte[] key = new byte[32];
        byte[] message = new byte[500];
        Arrays.fill(message, (byte) 41);
        var sender = new ChatTransport(() -> wire, wire::add, key, (s, p) -> fail(), (s, p) -> fail(), clock::get);
        var receiver = new ChatTransport(Object::new, line -> fail(), key, (s, p) -> fail(), (s, p) -> fail(), clock::get);
        sender.api().register(17, (s, p) -> fail());
        receiver.api().register(17, (s, p) -> {
            assertEquals("Alice", s);
            delivered.add(p);
        });

        sender.api().send(17, message);
        drain(sender, clock);
        assertTrue(wire.size() > 1);
        assertTrue(wire.stream().allMatch(line -> line.length() <= 256));
        assertTrue(wire.stream().noneMatch(line -> line.contains("Krypt04Mcg") || line.contains("OpenPGP")));
        var parser = new FragmentService();
        byte[] first = Base64Url.decode(parser.parse(wire.getFirst()).payload());
        sender.api().send(17, message);
        int firstBatch = wire.size();
        drain(sender, clock);
        byte[] second = Base64Url.decode(parser.parse(wire.get(firstBatch)).payload());
        assertFalse(Arrays.equals(Arrays.copyOf(first, 12), Arrays.copyOf(second, 12)));
        var firstLines = new ArrayList<>(wire.subList(0, firstBatch));
        Collections.reverse(firstLines);
        firstLines.forEach(line -> receiver.receive("Alice", line));
        assertEquals(1, delivered.size());
        assertArrayEquals(message, delivered.getFirst());

        receiver.receive("Alice", "a normal chat message");
        wire.set(firstBatch, alter(wire.get(firstBatch)));
        wire.subList(firstBatch, wire.size()).forEach(line -> receiver.receive("Alice", line));
        assertEquals(1, delivered.size());
        byte[] wrongKey = new byte[32];
        wrongKey[0] = 1;
        receiver.setKey(wrongKey);
        firstLines.forEach(line -> receiver.receive("Alice", line));
        assertEquals(1, delivered.size());
        assertThrows(IllegalArgumentException.class, () -> sender.api().send(99, message));
        assertThrows(IllegalArgumentException.class, () -> sender.api().register(17, (s, p) -> {}));
        assertThrows(IllegalArgumentException.class, () -> sender.api().send(17, new byte[13_000]));
    }

    @Test
    void receivesDecoratedAndSystemChatWithStrictFragmentParsing() throws Exception {
        AtomicLong clock = new AtomicLong();
        var wire = new ArrayList<String>();
        var delivered = new ArrayList<String>();
        var sender = new ChatTransport(() -> wire, wire::add, new byte[32], (s, p) -> {}, (s, p) -> {}, clock::get);
        var receiver = new ChatTransport(() -> wire, line -> fail(), new byte[32],
                (s, p) -> delivered.add(s), (s, p) -> fail(), clock::get);
        sender.api().send(1, new byte[500]);
        drain(sender, clock);
        wire.forEach(line -> assertFalse(receiver.receivePlayerChat("Bob", null, "<Alice> " + line, "Carol")));
        wire.forEach(line -> assertFalse(receiver.receiveDisplayedChat("<Alice> " + line, "Alice")));
        wire.forEach(line -> assertTrue(sender.receiveDisplayedChat("<Alice> " + line, "Alice")));
        assertFalse(sender.receivePlayerChat("Alice", alter(wire.getFirst()), null, "Alice"));
        wire.forEach(line -> assertTrue(sender.receivePlayerChat("Alice", line, "<Alice> " + line, "Alice")));
        assertFalse(receiver.receiveDisplayedChat("<Alice> hello", "Bob"));
        wire.forEach(line -> receiver.receiveDisplayedChat("<Alice> " + line + " extra text", "Bob"));
        assertTrue(delivered.isEmpty());

        for (int i = 0; i < wire.size(); i++) {
            String line = wire.get(i);
            boolean hidden;
            if (i % 2 == 0) {
                hidden = receiver.receivePlayerChat("Alice", null, "<Alice> " + line, "Bob");
            } else {
                hidden = receiver.receiveDisplayedChat("Alice: " + line, "Bob");
            }
            assertTrue(hidden, "Every fragment must be hidden before the chat HUD renders");
        }
        assertFalse(receiver.receiveDisplayedChat("<Alice> " + "0".repeat(32) + " 01 01 AAAA", "Bob"));
        assertTrue(receiver.receiveDisplayedChat("<Alice> " + "0".repeat(32) + " 00 01 " + "A".repeat(48), "Bob"));
        assertEquals(java.util.List.of("Alice"), delivered);
        clock.addAndGet(java.time.Duration.ofMinutes(2).toNanos());
        assertFalse(sender.receiveDisplayedChat("<Alice> " + wire.getFirst(), "Alice"));
    }

    @Test
    void directChatChoosesOneRoutePerMessage() throws Exception {
        var clock = new AtomicLong();
        var chatLines = new ArrayList<String>();
        var relayed = new ArrayList<String>();
        var delivered = new ArrayList<byte[]>();
        var available = new java.util.concurrent.atomic.AtomicBoolean(true);
        var sender = new ChatTransport(() -> chatLines, chatLines::add, new byte[32],
                (peer, packet) -> fail(), (peer, packet) -> fail(), clock::get);
        var receiver = new ChatTransport(() -> relayed, line -> fail(), new byte[32],
                (peer, packet) -> {
                    assertEquals("Alice", peer);
                    delivered.add(packet);
                }, (peer, packet) -> fail(), clock::get);
        sender.setRelay(available::get, (target, line) -> {
            assertEquals("Bob", target);
            relayed.add(line);
        });
        byte[] message = new byte[500];

        sender.sendDirect(1, "Bob", message);
        sender.tick();
        assertTrue(chatLines.isEmpty());
        assertTrue(relayed.size() > 1);
        relayed.forEach(line -> receiver.receiveLargeRelayFragment("Alice", line));
        assertTrue(delivered.isEmpty(), "The large relay route only accepts MLS traffic");
        relayed.forEach(line -> receiver.receiveRelayFragment("Alice", line));
        assertArrayEquals(message, delivered.getFirst());

        available.set(false);
        sender.sendDirect(1, "Bob", message);
        available.set(true);
        sender.tick();
        sender.tick();
        assertEquals(1, chatLines.size(), "Ordinary chat still waits between fragments");
        drain(sender, clock);
        chatLines.forEach(line -> receiver.receive("Alice", line));
        assertEquals(2, delivered.size());
        assertArrayEquals(message, delivered.getLast());
        chatLines.clear();

        int beforeFailure = relayed.size();
        sender.setRelay(available::get, (target, line) -> {
            relayed.add(line);
            available.set(false);
        });
        sender.sendDirect(1, "Bob", message);
        assertThrows(IllegalStateException.class, sender::tick);
        assertEquals(beforeFailure + 1, relayed.size());
        drain(sender, clock);
        assertTrue(chatLines.isEmpty());
    }

    @Test
    void reportsReceiveProgressForUniqueFragmentsAndTimeout() {
        var clock = new AtomicLong();
        var updates = new ArrayList<TransferProgressTracker.Update>();
        var receiver = new ChatTransport(Object::new, line -> fail(), new byte[32],
                (sender, packet) -> fail(), (sender, packet) -> fail(), clock::get);
        receiver.setProgressListener(updates::add);
        var lines = new FragmentService().fragment(new byte[250]);

        receiver.receive("Alice", lines.getFirst());
        receiver.receive("Alice", lines.getFirst());
        receiver.receive("Bob", lines.getFirst());
        assertEquals(2, updates.size());
        assertEquals(TransferProgressTracker.Direction.RECEIVE, updates.getFirst().direction());
        assertEquals(1, updates.getFirst().completed());
        assertNotEquals(updates.get(0).id(), updates.get(1).id());

        receiver.receive("Alice", lines.getLast());
        assertEquals(TransferProgressTracker.Status.COMPLETE, updates.getLast().status());
        clock.addAndGet(java.time.Duration.ofMinutes(2).toNanos());
        receiver.tick();
        assertEquals(TransferProgressTracker.Status.TIMED_OUT, updates.getLast().status());
        assertEquals("bob", updates.getLast().peer());
    }

    @Test
    void boundsReassemblyAndKeepsSourcesSeparateWithoutEvictingProgress() {
        var parser = new FragmentService();
        var clock = new AtomicLong();
        var receiver = new FragmentReassembler(clock::get);
        var accepted = parser.fragment(new byte[400]);
        var first = parser.parse(accepted.getFirst());
        assertNull(receiver.accept("Alice", first));
        for (int i = 0; i < 20; i++) {
            var flood = parser.fragment(new byte[400]);
            int index = i;
            flood.forEach(line -> {
                if (index < 4 || line.equals(flood.getFirst())) receiver.accept("Mallory", parser.parse(line));
            });
        }
        byte[] decoded = null;
        for (var line : accepted.subList(1, accepted.size())) {
            assertNull(receiver.accept("Bob", parser.parse(line)));
            decoded = receiver.accept("Alice", parser.parse(line));
        }
        assertArrayEquals(new byte[400], decoded);

        assertNull(parser.parse("a".repeat(257)));
        assertNull(parser.parse("0".repeat(32) + " 98 99 " + "a".repeat(216)));
        assertNull(parser.parse("0".repeat(32) + " 00 02 a"));
        assertNull(receiver.accept("Alice", first));
        clock.addAndGet(120_000_000_000L);
        accepted.subList(1, accepted.size()).forEach(line -> assertNull(receiver.accept("Alice", parser.parse(line))));
    }

    private static String alter(String line) {
        int payload = line.lastIndexOf(' ') + 1;
        return line.substring(0, payload) + (line.charAt(payload) == 'A' ? 'B' : 'A') + line.substring(payload + 1);
    }

    private static void drain(ChatTransport transport, AtomicLong clock) {
        for (int i = 0; i < 20; i++) {
            transport.tick();
            clock.addAndGet(1_050_000_000L);
        }
    }
}
