package dev.krypt04mcg.chat;

import java.util.ArrayDeque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Bounded, connection-bound queue, accessed only on the client thread. */
final class FragmentSendQueue {
    private static final int MAX_PENDING_FRAGMENTS = 80;
    private static final long PACING = 1_050_000_000L;
    private static final long DEADLINE = 115_000_000_000L;
    private final ArrayDeque<Delivery> pending = new ArrayDeque<>();
    private final Supplier<?> connection;
    private final LongSupplier clock;
    private long nextSend;
    private long nextBatchId;
    private Consumer<TransferProgressTracker.Update> progress = ignored -> {};

    FragmentSendQueue(Supplier<?> connection, LongSupplier clock) {
        this.connection = connection;
        this.clock = clock;
        this.nextSend = clock.getAsLong();
    }

    boolean idleAndConnected() {
        Object current = connection.get();
        discardStale(current);
        return current != null && pending.isEmpty();
    }

    void enqueue(List<String> fragments, Consumer<String> sender) {
        Object current = connection.get();
        discardStale(current);
        if (current == null) throw new IllegalStateException("Not connected to a server");
        if (fragments.size() > MAX_PENDING_FRAGMENTS - pending.size()) {
            throw new IllegalStateException("Encrypted message send queue is full");
        }
        if (fragments.isEmpty()) return;
        Objects.requireNonNull(sender);
        long now = clock.getAsLong();
        long duration = Math.max(0, nextSend - now) + (pending.size() + fragments.size() - 1L) * PACING;
        if (duration >= DEADLINE) {
            throw new IllegalStateException("Encrypted chat queue would exceed its deadline");
        }
        Batch batch = new Batch(Long.toUnsignedString(++nextBatchId), fragments.size(), now);
        for (String fragment : fragments) {
            pending.addLast(new Delivery(current, sender,
                    fragment, batch));
        }
        report(batch, TransferProgressTracker.Status.QUEUED);
    }

    void setProgressListener(Consumer<TransferProgressTracker.Update> progress) {
        this.progress = Objects.requireNonNull(progress);
    }

    void tick() {
        discardStale(connection.get());
        long now = clock.getAsLong();
        if (pending.isEmpty() || now - nextSend < 0) return;
        Delivery delivery = pending.removeFirst();
        nextSend = now + PACING;
        try {
            if (now - delivery.batch.queuedAt >= DEADLINE) {
                throw new IllegalStateException("Encrypted chat send deadline expired; send a new message");
            }
            delivery.sender.accept(delivery.fragment);
        } catch (RuntimeException e) {
            report(delivery.batch, TransferProgressTracker.Status.FAILED);
            cancelPending(delivery.batch);
            throw e;
        }
        delivery.batch.sent++;
        report(delivery.batch, delivery.batch.sent == delivery.batch.total
                ? TransferProgressTracker.Status.COMPLETE : TransferProgressTracker.Status.TRANSFERRING);
    }

    void clear() {
        cancelPending(null);
    }

    private void cancelPending(Batch failed) {
        var cancelled = new LinkedHashSet<Batch>();
        for (Delivery delivery : pending) {
            if (delivery.batch != failed && cancelled.add(delivery.batch)) {
                report(delivery.batch, TransferProgressTracker.Status.CANCELLED);
            }
        }
        pending.clear();
    }

    private void discardStale(Object current) {
        if (!pending.isEmpty() && pending.peekFirst().connection != current) clear();
    }

    private void report(Batch batch, TransferProgressTracker.Status status) {
        progress.accept(new TransferProgressTracker.Update(TransferProgressTracker.Direction.SEND,
                batch.id, "", batch.sent, batch.total, status));
    }

    private static final class Batch {
        private final String id;
        private final int total;
        private final long queuedAt;
        private int sent;

        private Batch(String id, int total, long queuedAt) {
            this.id = id;
            this.total = total;
            this.queuedAt = queuedAt;
        }
    }

    private record Delivery(Object connection, Consumer<String> sender, String fragment, Batch batch) {}
}
