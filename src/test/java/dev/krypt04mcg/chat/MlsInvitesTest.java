package dev.krypt04mcg.chat;

import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class MlsInvitesTest {
    @TempDir Path root;

    @Test
    void authenticatesInvitationAndUpdatesExistingMembers() throws Exception {
        Client alice = new Client("Alice");
        Client bob = new Client("Bob");
        Client carol = new Client("Carol");
        Map<String, Client> clients = Map.of(alice.name, alice, bob.name, bob, carol.name, carol);
        for (Client client : clients.values()) {
            client.transport.setRelay(() -> true, (target, line) -> {
                assertTrue(line.length() <= 256, "Initial invitation must fit the existing version-2 codec");
                clients.get(target).transport.receiveRelayFragment(client.name, line);
            });
            client.transport.setLargeRelay((target, line) -> {
                client.relayTargets.add(target);
                clients.get(target).transport.receiveLargeRelayFragment(client.relaySender, line);
            });
        }
        alice.pin(bob);
        alice.pin(carol);
        carol.pin(alice);
        alice.mls.create(alice.name);

        alice.invites.invite(bob.name);
        alice.transport.tick();
        assertTrue(bob.notices.isEmpty(), "An unpinned inviter must not reach the UI");
        assertThrows(Exception.class, () -> bob.invites.accept(alice.name));
        bob.pin(alice);

        alice.invites.invite(bob.name);
        alice.transport.tick();
        assertEquals(List.of("invite_received"), bob.notices);
        assertFalse(bob.mls.active());
        assertThrows(Exception.class, () -> bob.invites.accept(carol.name));
        bob.invites.accept(alice.name);
        bob.transport.tick();
        assertFalse(bob.mls.active());
        alice.transport.tick();
        assertEquals("hello", bob.mls.decrypt(alice.mls.encrypt("hello")));

        alice.invites.invite(carol.name);
        alice.transport.tick();
        carol.invites.accept(alice.name);
        carol.transport.tick();
        alice.transport.tick();
        alice.relayTargets.clear();
        alice.invites.sendMessage("three members");
        alice.transport.tick();
        assertEquals(java.util.Set.of("Bob", "Carol"), java.util.Set.copyOf(alice.relayTargets));
        assertTrue(alice.publicChat.isEmpty());
        var firstGroupMessage = new MlsChat.ReceivedMessage(alice.mls.status().localLeaf(), "Alice", "three members");
        assertEquals(List.of(firstGroupMessage), bob.groupMessages);
        assertEquals(List.of(firstGroupMessage), carol.groupMessages);

        bob.relayTargets.clear();
        bob.relaySender = "Mallory"; // A transport attribution is not an MLS identity.
        bob.invites.sendMessage("from a member");
        bob.transport.tick();
        assertEquals(java.util.Set.of("Alice", "Carol"), java.util.Set.copyOf(bob.relayTargets));
        assertTrue(bob.publicChat.isEmpty());
        var secondGroupMessage = new MlsChat.ReceivedMessage(bob.mls.status().localLeaf(), "Bob", "from a member");
        assertEquals(List.of(secondGroupMessage), alice.groupMessages);
        assertEquals(List.of(firstGroupMessage, secondGroupMessage), carol.groupMessages);

        bob.pin(carol);
        carol.pin(bob);
        var unauthorized = carol.mls.remove(alice.mls.status().localLeaf());
        byte[] control = ByteBuffer.allocate(1 + 2 * Long.BYTES + unauthorized.commit().length)
                .put((byte) 4).putLong(0).putLong(0).put(unauthorized.commit()).array();
        long epoch = bob.mls.status().epoch();
        carol.transport.sendControls(Map.of(bob.name, carol.pgp.encryptControl(bob.name, control)));
        carol.transport.tick();
        assertEquals(epoch, bob.mls.status().epoch(), "A pinned member is not the group operator");

        alice.invites.remove(bob.mls.status().localLeaf());
        alice.transport.tick();
        assertFalse(bob.mls.active());
        assertEquals("group_left", bob.notices.getLast());
        alice.relayTargets.clear();
        alice.invites.sendMessage("after removal");
        alice.transport.tick();
        assertEquals(java.util.Set.of("Carol"), java.util.Set.copyOf(alice.relayTargets));
        assertEquals(List.of(firstGroupMessage), bob.groupMessages);
        assertEquals(new MlsChat.ReceivedMessage(alice.mls.status().localLeaf(), "Alice", "after removal"),
                carol.groupMessages.getLast());

        alice.transport.setRelay(() -> false, (target, line) -> fail("Unavailable relay was used"));
        alice.invites.sendMessage("fallback");
        alice.transport.tick();
        assertEquals(1, alice.publicChat.size());
    }

    @Test
    void rejectsAnInviteeCredentialClaimingAnotherPlayerName() throws Exception {
        var group = new MlsChat();
        group.create("Alice");
        byte[] keyPackage = new MlsChat().keyPackage("Carol");

        assertThrows(java.io.IOException.class, () -> group.addInvited(keyPackage, "Bob"));
        assertEquals(1, group.memberCount());
    }

    @Test
    void neverFallsBackToPublicChatForInvitations() throws Exception {
        Client alice = new Client("Alice");
        alice.mls.create(alice.name);
        assertThrows(Exception.class, () -> alice.invites.invite("Bob"));
        assertTrue(alice.notices.isEmpty());
        assertFalse(alice.invites.managed());
    }

    private final class Client {
        private final String name;
        private String relaySender;
        private final Path account;
        private final String fingerprint;
        private final OpenPgp pgp;
        private final MlsChat mls = new MlsChat();
        private final List<String> notices = new ArrayList<>();
        private final List<String> relayTargets = new ArrayList<>();
        private final List<MlsChat.ReceivedMessage> groupMessages = new ArrayList<>();
        private final List<String> publicChat = new ArrayList<>();
        private final ChatTransport transport;
        private final MlsInvites invites;

        private Client(String name) throws Exception {
            this.name = name;
            relaySender = name;
            account = root.resolve(name);
            pgp = new OpenPgp(account, name);
            fingerprint = pgp.exportKey();
            transport = new ChatTransport(() -> this, publicChat::add, new byte[32],
                    (sender, packet) -> fail(), (sender, packet) -> groupMessages.add(mls.decryptMessage(packet)));
            transport.setRelay(() -> true, (target, line) -> fail("Unexpected ordinary relay payload"));
            invites = new MlsInvites(name, mls, pgp, transport, (key, args) -> notices.add(key));
            transport.setControlReceiver(invites::receive);
        }

        private void pin(Client other) throws Exception {
            Files.copy(other.account.resolve("public.asc"), account.resolve("contact.asc"),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            pgp.importContact(other.name, other.fingerprint);
        }
    }
}
