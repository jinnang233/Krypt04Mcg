package dev.krypt04mcg.chat;

import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.crypto.OpenPgp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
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

    @Test
    void removeExplainsAnInactiveGroupOwnLeafAndEmptySlot() throws Exception {
        var notices = new ArrayList<String>();
        var chat = new ChatSendService(root, "Alice", new Krypt04McgConfig(), () -> null,
                line -> fail(), (key, args) -> notices.add(key), (value, path) -> fail());

        assertEquals(0, chat.removeMember(0));
        assertEquals("group_inactive", notices.getLast());
        assertEquals(1, chat.createGroup());
        assertEquals(0, chat.removeMember(0));
        assertEquals("remove_target", notices.getLast());
        assertEquals(0, chat.removeMember(1));
        assertEquals("remove_target", notices.getLast());
        assertTrue(chat.hasGroup());
    }

    @Test
    void inviteExplainsMissingPrerequisitesAndCanBeRetried() throws Exception {
        var notices = new ArrayList<String>();
        var relayLines = new ArrayList<String>();
        var room = new Object();
        Path alice = root.resolve("alice");
        var chat = new ChatSendService(alice, "Alice", new Krypt04McgConfig(), () -> room,
                line -> fail("An invitation must use the relay"), (key, args) -> notices.add(key),
                (value, path) -> fail("No file should be exported"));

        assertEquals(0, chat.inviteMember("Bob"));
        assertEquals("group_inactive", notices.getLast());
        assertEquals(1, chat.createGroup());
        assertEquals(0, chat.inviteMember("Alice"));
        assertEquals("invite_target", notices.getLast());
        assertEquals(0, chat.inviteMember("Bob"));
        assertEquals("invite_relay", notices.getLast());
        chat.transport().setRelay(() -> true, (target, line) -> {
            assertEquals("Bob", target);
            relayLines.add(line);
        });
        chat.transport().setLargeRelay((target, line) -> fail("First contact uses legacy-size fragments"));
        assertEquals(0, chat.inviteMember("Bob"));
        assertEquals("invite_contact", notices.getLast());

        Path bob = root.resolve("bob");
        String fingerprint = new OpenPgp(bob, "Bob").exportKey();
        Files.copy(bob.resolve("public.asc"), alice.resolve("contact.asc"));
        assertEquals(1, chat.importContact("Bob", fingerprint));
        assertEquals(1, chat.inviteMember("Bob"));
        assertEquals("invite_sent", notices.getLast());
        assertEquals(0, chat.inviteMember("Bob"));
        assertEquals("group_wait", notices.getLast());
        chat.transport().tick();
        assertFalse(relayLines.isEmpty());
        assertTrue(chat.hasGroup());
    }

}
