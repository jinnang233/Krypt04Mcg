package dev.krypt04mcg.fragment;

import dev.krypt04mcg.model.Fragment;
import dev.krypt04mcg.util.Base64Url;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/** This accepts only fragments returned by FragmentService.parse. */
public final class FragmentReassembler {
    private static final long TIMEOUT = Duration.ofMinutes(2).toNanos();
    private static final int MAX_PARTIALS = 32;
    private static final int MAX_PER_SENDER = 4;
    private final Map<Source, Partial> partials = new HashMap<>();
    private final LongSupplier clock;

    public FragmentReassembler(LongSupplier clock) {
        this.clock = clock;
    }

    public byte[] accept(String sender, Fragment fragment) {
        expire();
        Source source = new Source(sender, fragment.messageId());
        Partial partial = partials.get(source);
        if (partial == null) {
            if (partials.size() >= MAX_PARTIALS || partials.keySet().stream()
                    .filter(key -> key.sender().equals(sender)).count() >= MAX_PER_SENDER) return null;
            partial = new Partial(fragment.total(), clock.getAsLong());
            partials.put(source, partial);
        }
        if (fragment.total() != partial.parts.length || partial.parts[fragment.index()] != null) return null;
        partial.parts[fragment.index()] = fragment.payload();
        if (++partial.received != fragment.total()) return null;

        partials.remove(source);
        try {
            byte[] result = Base64Url.decode(String.join("", partial.parts));
            return result.length <= ChatTransferLimits.MAX_PACKET_BYTES ? result : null;
        } catch (IllegalArgumentException invalidBase64) {
            return null;
        }
    }

    public void expire() {
        long now = clock.getAsLong();
        partials.values().removeIf(partial -> now - partial.started >= TIMEOUT);
    }

    public void clear() {
        partials.clear();
    }

    private record Source(String sender, String id) {}

    private static final class Partial {
        final String[] parts;
        final long started;
        int received;

        Partial(int total, long started) {
            this.parts = new String[total];
            this.started = started;
        }
    }
}
