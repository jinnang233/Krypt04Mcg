package dev.krypt04mcg.chat;

import dev.krypt04mcg.config.Krypt04McgConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ChatSendServiceTest {
    @TempDir Path root;

    @Test
    void inactiveGroupIsAStatusRatherThanAnOperationFailure() throws Exception {
        var notices = new ArrayList<String>();
        var chat = new ChatSendService(root, "Alice", new Krypt04McgConfig(), () -> null,
                line -> fail("No message should be sent"), (key, args) -> notices.add(key),
                (value, path) -> fail("No file should be exported"));

        assertEquals(1, chat.showGroup());
        assertFalse(chat.send("#mls", "hello"));
        assertEquals(List.of("group_inactive", "group_inactive"), notices);

        assertEquals(1, chat.createGroup());
        assertEquals(1, chat.showGroup());
        assertEquals("group_status", notices.getLast());

        chat.disconnect();
        assertEquals(1, chat.showGroup());
        assertEquals("group_inactive", notices.getLast());
    }
}
