package dev.krypt04mcg.chat;

import dev.krypt04mcg.chat.ChatSendService.Refused;
import dev.krypt04mcg.crypto.OpenPgp;
import dev.krypt04mcg.fragment.ChatTransferLimits;
import dev.krypt04mcg.fragment.FragmentReassembler;
import dev.krypt04mcg.fragment.FragmentService;

import java.time.Duration;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Shares public certificates over the relay and keeps untrusted offers in memory. */
final class KeyShares {
    private static final int MAX_OFFERS = 8;
    private static final long OFFER_LIFETIME = Duration.ofMinutes(2).toNanos();
    private static final long CHECK_INTERVAL = Duration.ofMillis(250).toNanos();

    private final String owner;
    private final OpenPgp pgp;
    private final Supplier<?> connection;
    private final ChatSendService.Notice notice;
    private final LongSupplier clock;
    private final FragmentService fragments = new FragmentService(
            ChatTransferLimits.MAX_RELAY_LINE_LENGTH, OpenPgp.MAX_CERTIFICATE_BYTES);
    private final FragmentReassembler incoming;
    private final Map<String, Offer> offers = new HashMap<>();
    private BooleanSupplier available = () -> false;
    private BiConsumer<String, String> sendFragment;
    private long nextCertificateCheck;

    KeyShares(String owner, OpenPgp pgp, Supplier<?> connection, ChatSendService.Notice notice, LongSupplier clock) {
        this.owner = owner;
        this.pgp = pgp;
        this.connection = connection;
        this.notice = notice;
        this.clock = clock;
        incoming = new FragmentReassembler(clock, OpenPgp.MAX_CERTIFICATE_BYTES);
        nextCertificateCheck = clock.getAsLong();
    }

    void setRelay(BooleanSupplier available, BiConsumer<String, String> sendFragment) {
        this.available = available;
        this.sendFragment = sendFragment;
    }

    void share(String player) throws Exception {
        if (!isOtherPlayer(player)) throw new Refused("key_share_target");
        if (connection.get() == null || !available.getAsBoolean()) throw new Refused("key_share_unavailable");
        for (String fragment : fragments.fragment(pgp.publicCertificate())) {
            sendFragment.accept(player, fragment);
        }
        notice.show("key_share_sent", player);
    }

    void receive(String sender, String line) {
        if (connection.get() == null || !isOtherPlayer(sender)) return;
        long now = clock.getAsLong();
        expireOffers(now);
        String player = sender.toLowerCase(Locale.ROOT);
        if (offers.size() >= MAX_OFFERS || offers.containsKey(player)) return;

        var fragment = fragments.parse(line);
        if (fragment == null) return;
        byte[] certificate = incoming.accept(player, fragment);
        if (certificate == null || now - nextCertificateCheck < 0) return;
        // Bound certificate parsing and signature checking even when every transfer completes.
        nextCertificateCheck = now + CHECK_INTERVAL;
        String fingerprint;
        try {
            fingerprint = pgp.sharedFingerprint(certificate);
        } catch (Exception rejected) {
            return;
        }
        offers.put(player, new Offer(certificate, fingerprint, now));
        notice.show("key_share_offer", sender, fingerprint);
    }

    void accept(String player, String fingerprint, boolean replace) throws Exception {
        expireOffers(clock.getAsLong());
        String name = player.toLowerCase(Locale.ROOT);
        Offer offer = offers.get(name);
        if (connection.get() == null || offer == null) throw new Refused("key_share_missing", player);
        if (!offer.fingerprint().equalsIgnoreCase(fingerprint)) throw new Refused("key_share_mismatch", player);
        if (!pgp.importSharedContact(player, fingerprint, offer.certificate(), replace)) {
            throw new Refused("key_share_pinned", player);
        }
        offers.remove(name);
        notice.show("key_verified", player);
    }

    void expire() {
        incoming.expire();
        expireOffers(clock.getAsLong());
    }

    void clear() {
        incoming.clear();
        offers.clear();
        nextCertificateCheck = clock.getAsLong();
    }

    private void expireOffers(long now) {
        offers.values().removeIf(offer -> now - offer.receivedAt() >= OFFER_LIFETIME);
    }

    private boolean isOtherPlayer(String player) {
        return player != null && player.matches("[A-Za-z0-9_]{1,16}") && !player.equalsIgnoreCase(owner);
    }

    private record Offer(byte[] certificate, String fingerprint, long receivedAt) {}
}
