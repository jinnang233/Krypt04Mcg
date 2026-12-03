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
            client.transport.setControlRelay((target, line) ->
                    clients.get(target).transport.receiveControlFragment(client.name, line));
        }
        alice.pin(bob);
        alice.pin(carol);
        carol.pin(alice);
        alice.mls.create();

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
        byte[] groupMessage = alice.mls.encrypt("three members");
        assertEquals("three members", bob.mls.decrypt(groupMessage));
        assertEquals("three members", carol.mls.decrypt(groupMessage));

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
        assertEquals("after removal", carol.mls.decrypt(alice.mls.encrypt("after removal")));
    }

    @Test
    void neverFallsBackToPublicChatForInvitations() throws Exception {
        Client alice = new Client("Alice");
        alice.mls.create();
        assertThrows(Exception.class, () -> alice.invites.invite("Bob"));
        assertTrue(alice.notices.isEmpty());
        assertFalse(alice.invites.managed());
    }

    private final class Client {
        private final String name;
        private final Path account;
        private final String fingerprint;
        private final OpenPgp pgp;
        private final MlsChat mls = new MlsChat();
        private final List<String> notices = new ArrayList<>();
        private final ChatTransport transport;
        private final MlsInvites invites;

        private Client(String name) throws Exception {
            this.name = name;
            account = root.resolve(name);
            pgp = new OpenPgp(account, name);
            fingerprint = pgp.exportKey();
            transport = new ChatTransport(() -> this, line -> fail("Unexpected public chat"), new byte[32],
                    (sender, packet) -> fail(), (sender, packet) -> fail());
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
