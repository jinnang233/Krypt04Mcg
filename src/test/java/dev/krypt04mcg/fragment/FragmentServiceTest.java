package dev.krypt04mcg.fragment;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class FragmentServiceTest {
    @Test
    void preservesCurrentWireFormatAndBounds() {
        var service = new FragmentService();
        String first = service.fragment(new byte[163]).getFirst();
        assertEquals(255, first.length());
        assertEquals(" 00 02 ", first.substring(32, 39));
        assertEquals(8231, ChatTransferLimits.MAX_RELAY_LINE_LENGTH);
        assertNull(service.parse(first.replace(" 00 ", " 000 ")));
        assertThrows(IllegalArgumentException.class, () -> new FragmentService(39, 100));
    }

    @Test
    void widerCountersFitTheLineAndReassembleAtTheLimit() {
        for (int limit : new int[]{100, 1000}) {
            int length = ChatTransferLimits.headerLength(limit) + 4;
            var service = new FragmentService(length, 4096, limit);
            byte[] packet = new byte[3 * limit];
            new java.util.Random(42).nextBytes(packet);
            var lines = service.fragment(packet);
            assertEquals(limit, lines.size());
            assertEquals("0".repeat(Integer.toString(limit).length()), lines.getFirst().split(" ")[1]);
            var receiver = new FragmentReassembler(System::nanoTime);
            byte[] result = null;
            for (String line : lines.reversed()) {
                assertEquals(length, line.length());
                var part = service.parse(line);
                assertNotNull(part);
                result = receiver.accept("Alice", part);
            }
            assertArrayEquals(packet, result);
            assertNull(service.parse("a".repeat(32) + " " + limit + " " + limit + " AAAA"));
            assertThrows(IllegalArgumentException.class, () -> service.fragment(new byte[packet.length + 1]));
        }
    }
}
