package dev.krypt04mcg.fragment;

import dev.krypt04mcg.chat.TransferProgressTracker;
import dev.krypt04mcg.chat.TransferProgressTracker.Status;
import dev.krypt04mcg.model.Fragment;
import dev.krypt04mcg.util.Base64Url;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/** This accepts only fragments returned by FragmentService.parse. */
public final class FragmentReassembler {
    private static final long TIMEOUT = Duration.ofMinutes(2).toNanos();
    private static final int MAX_PARTIALS = 32;
    private static final int MAX_PER_SENDER = 4;
    private final Map<Source, Partial> partials = new HashMap<>();
    private final LongSupplier clock;
    private final int maxPacketBytes;
    private Consumer<TransferProgressTracker.Update> progress = update -> {};

    public FragmentReassembler(LongSupplier clock) {
        this(clock, ChatTransferLimits.MAX_PACKET_BYTES);
    }

    public FragmentReassembler(LongSupplier clock, int maxPacketBytes) {
        this.clock = clock;
        this.maxPacketBytes = maxPacketBytes;
    }

    public void setProgressListener(Consumer<TransferProgressTracker.Update> progress) {
        this.progress = progress;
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
        int encodedLength = partial.encodedLength + fragment.payload().length();
        if (encodedLength > (maxPacketBytes * 4 + 2) / 3) {
            partials.remove(source);
            report(source, partial, Status.FAILED);
            return null;
        }
        partial.encodedLength = encodedLength;
        partial.parts[fragment.index()] = fragment.payload();
        if (++partial.received < fragment.total()) {
            report(source, partial, Status.TRANSFERRING);
            return null;
        }

        partials.remove(source);
        byte[] result;
        try {
            result = Base64Url.decode(String.join("", partial.parts));
        } catch (IllegalArgumentException invalidBase64) {
            report(source, partial, Status.FAILED);
            return null;
        }
        if (result.length > maxPacketBytes) {
            report(source, partial, Status.FAILED);
            return null;
        }
        report(source, partial, Status.COMPLETE);
        return result;
    }

    public void expire() {
        long now = clock.getAsLong();
        var entries = partials.entrySet().iterator();
        while (entries.hasNext()) {
            var entry = entries.next();
            if (now - entry.getValue().started >= TIMEOUT) {
                entries.remove();
                report(entry.getKey(), entry.getValue(), Status.TIMED_OUT);
            }
        }
    }

    public void clear() {
        partials.forEach((source, partial) -> report(source, partial, Status.CANCELLED));
        partials.clear();
    }

    private void report(Source source, Partial partial, Status status) {
        progress.accept(new TransferProgressTracker.Update(TransferProgressTracker.Direction.RECEIVE,
                source.sender() + ":" + source.id(), source.sender(), partial.received, partial.parts.length, status));
    }

    private record Source(String sender, String id) {}

    private static final class Partial {
        final String[] parts;
        final long started;
        int received;
        int encodedLength;

        Partial(int total, long started) {
            this.parts = new String[total];
            this.started = started;
        }
    }
}
