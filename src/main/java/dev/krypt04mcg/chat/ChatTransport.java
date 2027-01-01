package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.Krypt04McgApi;
import dev.krypt04mcg.fragment.ChatTransferLimits;
import dev.krypt04mcg.fragment.FragmentReassembler;
import dev.krypt04mcg.fragment.FragmentService;
import dev.krypt04mcg.model.Fragment;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** Minecraft carries only opaque Provider messages. The public default key authenticates no peer. */
public final class ChatTransport {
    static final int MLS_PROVIDER = 2;
    private static final int MLS_CONTROL = 3;
    private static final Pattern DISPLAY_CHAT = Pattern.compile("(?:<([A-Za-z0-9_]{1,16})> |([A-Za-z0-9_]{1,16}): )(.+)");
    private static final int MAGIC = 0x4b303402;
    private static final int HEADER = Integer.BYTES + 1;
    private static final int NONCE = 12;
    private static final int TAG = 16;
    private static final int MAX_RECENT_LINES = 2 * ChatTransferLimits.MAX_FRAGMENTS;
    private static final long ECHO_TIMEOUT = Duration.ofMinutes(2).toNanos();
    public static final int MAX_MESSAGE_BYTES = ChatTransferLimits.MAX_PACKET_BYTES - HEADER - NONCE - TAG;
    public static final int MAX_RELAY_MESSAGE_BYTES = ChatTransferLimits.MAX_RELAY_PACKET_BYTES - HEADER - NONCE - TAG;
    private final SecureRandom random = new SecureRandom();
    private final FragmentService fragments = new FragmentService();
    private final FragmentService relayFragments = new FragmentService(
            ChatTransferLimits.MAX_RELAY_LINE_LENGTH, ChatTransferLimits.MAX_RELAY_PACKET_BYTES);
    private final FragmentReassembler incoming;
    private final FragmentReassembler incomingRelay;
    private final FragmentSendQueue outgoing;
    private final Consumer<String> chat;
    private final Supplier<?> connection;
    private final LongSupplier clock;
    private final LinkedHashMap<Fragment, Long> recentSends = new LinkedHashMap<>();
    private Object echoConnection;
    private final Krypt04McgApi api;
    private SecretKeySpec key;
    private BooleanSupplier relayAvailable = () -> false;
    private BiConsumer<String, String> relaySender;
    private BiConsumer<String, String> largeRelaySender;
    private Krypt04McgApi.Provider controlReceiver;

    private enum Route { CHAT, RELAY, LARGE_RELAY }

    public ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                         Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls) {
        this(connection, chat, key, openPgp, mls, System::nanoTime);
    }

    ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                  Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls,
                  LongSupplier clock) {
        this.chat = chat;
        this.connection = connection;
        this.clock = clock;
        incoming = new FragmentReassembler(clock);
        incomingRelay = new FragmentReassembler(clock, ChatTransferLimits.MAX_RELAY_PACKET_BYTES);
        outgoing = new FragmentSendQueue(connection, clock);
        api = new Krypt04McgApi(this::send, openPgp, mls, this::sendProviderRelay);
        setKey(key);
    }

    public Krypt04McgApi api() {
        return api;
    }

    public void setKey(byte[] keyBytes) {
        if (keyBytes.length != 32) throw new IllegalArgumentException("Expected a 32-byte obfuscation key");
        key = new SecretKeySpec(keyBytes, "AES");
        clear();
    }

    public void setRelay(BooleanSupplier available, BiConsumer<String, String> sender) {
        relayAvailable = available;
        relaySender = sender;
    }

    public void setLargeRelay(BiConsumer<String, String> sender) {
        largeRelaySender = sender;
    }

    void setControlReceiver(Krypt04McgApi.Provider receiver) {
        controlReceiver = receiver;
    }

    boolean largeRelayAvailable() {
        return largeRelaySender != null && relayAvailable.getAsBoolean();
    }

    void sendInvitation(String target, byte[] message) throws GeneralSecurityException {
        if (!largeRelayAvailable()) throw new IllegalStateException("MLS invitations require the Minecraft relay");
        // Keep the first contact within the version-2 codec limit. Larger version-3 packets
        // are sent only after the invitee demonstrates support by accepting.
        send(MLS_CONTROL, message, line -> sendRelay(target, line), false);
    }

    private void sendProviderRelay(int provider, String recipient, byte[] message) throws GeneralSecurityException {
        if (!validSender(recipient)) throw new IllegalArgumentException("Invalid relay recipient");
        var lines = relayFragments.fragment(seal(provider, message, MAX_RELAY_MESSAGE_BYTES));
        var submissions = new ArrayList<Runnable>(lines.size());
        queueRelayLines(submissions, recipient, lines);
        outgoing.enqueue(submissions, false);
    }

    void sendControls(Map<String, byte[]> messages) throws GeneralSecurityException {
        var submissions = new ArrayList<Runnable>();
        for (var message : messages.entrySet()) {
            var lines = relayFragments.fragment(seal(MLS_CONTROL, message.getValue(), MAX_RELAY_MESSAGE_BYTES));
            queueRelayLines(submissions, message.getKey(), lines);
        }
        outgoing.enqueue(submissions, false);
    }

    void sendGroupRelay(List<String> recipients, byte[] message) throws GeneralSecurityException {
        if (recipients.isEmpty()) return;
        var lines = relayFragments.fragment(seal(MLS_PROVIDER, message, MAX_MESSAGE_BYTES));
        var submissions = new ArrayList<Runnable>();
        for (String recipient : recipients) {
            queueRelayLines(submissions, recipient, lines);
        }
        outgoing.enqueue(submissions, false);
    }

    private void queueRelayLines(List<Runnable> submissions, String recipient, List<String> lines) {
        if (!largeRelayAvailable()) throw new IllegalStateException("The chat relay channel is not available");
        for (String line : lines) {
            submissions.add(() -> {
                if (!largeRelayAvailable()) throw new IllegalStateException("The chat relay channel is no longer available");
                largeRelaySender.accept(recipient, line);
            });
        }
    }

    public void receiveRelayFragment(String sender, String line) {
        receiveRelayFragment(sender, line, Route.RELAY);
    }

    public void receiveLargeRelayFragment(String sender, String line) {
        receiveRelayFragment(sender, line, Route.LARGE_RELAY);
    }

    private void receiveRelayFragment(String sender, String line, Route route) {
        if (!validSender(sender)) return;
        var parser = route == Route.LARGE_RELAY ? relayFragments : fragments;
        var fragment = parser.parse(line);
        if (fragment != null) accept(sender, fragment, route);
    }

    void sendDirect(int provider, String recipient, byte[] message) throws GeneralSecurityException {
        if (!relayAvailable.getAsBoolean()) {
            send(provider, message);
            return;
        }
        send(provider, message, line -> sendRelay(recipient, line), false);
    }

    private void sendRelay(String recipient, String line) {
        if (!relayAvailable.getAsBoolean()) {
            throw new IllegalStateException("The chat relay channel is no longer available");
        }
        relaySender.accept(recipient, line);
    }

    private void send(int provider, byte[] message) throws GeneralSecurityException {
        send(provider, message, this::sendLine, true);
    }

    private void send(int provider, byte[] message, Consumer<String> route, boolean pacedChat)
            throws GeneralSecurityException {
        outgoing.enqueue(fragments.fragment(seal(provider, message, MAX_MESSAGE_BYTES)), route, pacedChat);
    }

    private byte[] seal(int provider, byte[] message, int limit) throws GeneralSecurityException {
        if (message.length == 0 || message.length > limit) {
            throw new IllegalArgumentException("Protocol message exceeds Minecraft transport limits");
        }
        byte[] nonce = new byte[NONCE];
        random.nextBytes(nonce);
        byte[] plain = ByteBuffer.allocate(HEADER + message.length)
                .putInt(MAGIC).put((byte) provider).put(message).array();
        byte[] sealed = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(plain);
        return ByteBuffer.allocate(NONCE + sealed.length).put(nonce).put(sealed).array();
    }

    private void sendLine(String line) {
        chat.accept(line);
        updateEchoCache();
        recentSends.put(fragments.parse(line), clock.getAsLong());
        if (recentSends.size() > MAX_RECENT_LINES) recentSends.pollFirstEntry();
    }

    private void updateEchoCache() {
        Object current = connection.get();
        if (echoConnection != current) {
            recentSends.clear();
            echoConnection = current;
        }
        long now = clock.getAsLong();
        recentSends.values().removeIf(sent -> now - sent >= ECHO_TIMEOUT);
    }

    public void receive(String sender, String line) {
        receivePlayerChat(sender, line, null, null);
    }

    /** Returns true when the client should suppress this transport fragment from chat. */
    public boolean receivePlayerChat(String sender, String body, String displayed, String localPlayer) {
        if (!validSender(sender)) return false;
        var fragment = fragments.parse(body);
        if (fragment == null && displayed != null && displayed.length() <= ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH + 19) {
            var match = DISPLAY_CHAT.matcher(displayed);
            if (match.matches() && sender.equalsIgnoreCase(displaySender(match))) {
                fragment = fragments.parse(match.group(3));
            }
            if (fragment == null) fragment = fragments.parse(displayed);
        }
        if (fragment == null) return false;
        if (sender.equalsIgnoreCase(localPlayer)) {
            updateEchoCache();
            return recentSends.containsKey(fragment);
        }
        accept(sender, fragment, Route.CHAT);
        // Chat events decide visibility per line, before a multipart envelope can be verified.
        return true;
    }

    private void accept(String sender, Fragment fragment, Route route) {
        var reassembler = route == Route.LARGE_RELAY ? incomingRelay : incoming;
        byte[] packet = reassembler.accept(sender.toLowerCase(Locale.ROOT), fragment);
        if (packet == null || packet.length <= NONCE + TAG + HEADER) return;
        ByteBuffer plain;
        try {
            byte[] nonce = java.util.Arrays.copyOf(packet, NONCE);
            plain = ByteBuffer.wrap(cipher(Cipher.DECRYPT_MODE, nonce)
                    .doFinal(packet, NONCE, packet.length - NONCE));
        } catch (GeneralSecurityException rejected) {
            return;
        }
        if (plain.getInt() != MAGIC) return;
        int provider = Byte.toUnsignedInt(plain.get());
        if (provider == MLS_CONTROL) {
            if (route == Route.CHAT || controlReceiver == null) return;
        } else if (route == Route.LARGE_RELAY && provider < 16
                && (provider != MLS_PROVIDER || plain.remaining() > MAX_MESSAGE_BYTES)) {
            // Only MLS controls may exceed the chat limit among built-in providers.
            return;
        }
        byte[] protocol = new byte[plain.remaining()];
        plain.get(protocol);
        try {
            if (provider == MLS_CONTROL) {
                controlReceiver.receive(sender, protocol);
            } else if (route == Route.LARGE_RELAY && provider >= 16) {
                api.receiveRelay(provider, sender, protocol);
            } else {
                api.receive(provider, sender, protocol);
            }
        } catch (Exception rejected) {
            // Public-key traffic commonly belongs to other players. Never log arbitrary input.
        }
    }

    public boolean receiveDisplayedChat(String displayed, String localPlayer) {
        if (displayed == null || displayed.length() > ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH + 19) return false;
        var match = DISPLAY_CHAT.matcher(displayed);
        if (!match.matches()) return false;
        String sender = displaySender(match);
        return receivePlayerChat(sender, match.group(3), null, localPlayer);
    }

    private static boolean validSender(String sender) {
        return sender != null && sender.matches("[A-Za-z0-9_]{1,16}");
    }

    private static String displaySender(java.util.regex.Matcher match) {
        return match.group(1) == null ? match.group(2) : match.group(1);
    }

    boolean readyForGroupSend() {
        return outgoing.idleAndConnected();
    }

    public void tick() {
        updateEchoCache();
        incoming.expire();
        incomingRelay.expire();
        outgoing.tick();
    }

    public void setProgressListener(Consumer<TransferProgressTracker.Update> listener) {
        outgoing.setProgressListener(listener);
        incoming.setProgressListener(listener);
    }

    public void clear() {
        incoming.clear();
        incomingRelay.clear();
        outgoing.clear();
    }

    private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG * 8, nonce));
        return cipher;
    }
}
