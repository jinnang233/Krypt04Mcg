package dev.krypt04mcg.chat;

import dev.krypt04mcg.fragment.ChatTransferLimits;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Bounded, connection-bound queue, accessed only on the client thread. */
final class FragmentSendQueue {
    private static final int MAX_PENDING_FRAGMENTS = ChatTransferLimits.MAX_FRAGMENTS;
    private static final long PACING = 1_050_000_000L;
    private static final long DEADLINE = 115_000_000_000L;
    private final ArrayDeque<Delivery> pending = new ArrayDeque<>();
    private final Supplier<?> connection;
    private final LongSupplier clock;
    private long nextChatSend;
    private long nextBatchId;
    private Consumer<TransferProgressTracker.Update> progress = ignored -> {};

    FragmentSendQueue(Supplier<?> connection, LongSupplier clock) {
        this.connection = connection;
        this.clock = clock;
        this.nextChatSend = clock.getAsLong();
    }

    boolean idleAndConnected() {
        Object current = connection.get();
        discardStale(current);
        return current != null && pending.isEmpty();
    }

    void enqueue(List<String> fragments, Consumer<String> sender, boolean pacedChat) {
        var submissions = new ArrayList<Runnable>(fragments.size());
        for (String fragment : fragments) {
            submissions.add(() -> sender.accept(fragment));
        }
        enqueue(submissions, pacedChat);
    }

    void enqueue(List<Runnable> fragments, boolean pacedChat) {
        Object current = connection.get();
        discardStale(current);
        if (current == null) throw new IllegalStateException("Not connected to a server");
        if (fragments.size() > MAX_PENDING_FRAGMENTS - pending.size()) {
            throw new IllegalStateException("Encrypted message send queue is full");
        }
        if (fragments.isEmpty()) return;
        long now = clock.getAsLong();
        long chatFragments = pending.stream().filter(delivery -> delivery.batch.pacedChat).count();
        if (pacedChat) chatFragments += fragments.size();
        long duration = chatFragments == 0 ? 0
                : Math.max(0, nextChatSend - now) + (chatFragments - 1) * PACING;
        if (duration >= DEADLINE) {
            throw new IllegalStateException("Encrypted chat queue would exceed its deadline");
        }
        Batch batch = new Batch(Long.toUnsignedString(++nextBatchId), fragments.size(), now, pacedChat);
        for (Runnable fragment : fragments) {
            pending.addLast(new Delivery(current, fragment, batch));
        }
        report(batch, TransferProgressTracker.Status.QUEUED);
    }

    void setProgressListener(Consumer<TransferProgressTracker.Update> progress) {
        this.progress = Objects.requireNonNull(progress);
    }

    void tick() {
        discardStale(connection.get());
        long now = clock.getAsLong();
        for (int sent = 0; sent < MAX_PENDING_FRAGMENTS && !pending.isEmpty(); sent++) {
            Delivery delivery = pending.peekFirst();
            if (delivery.batch.pacedChat && now - nextChatSend < 0) return;
            pending.removeFirst();
            if (delivery.batch.pacedChat) nextChatSend = now + PACING;
            submit(delivery, now);
        }
    }

    private void submit(Delivery delivery, long now) {
        try {
            if (now - delivery.batch.queuedAt >= DEADLINE) {
                throw new IllegalStateException("Encrypted chat send deadline expired; send a new message");
            }
            delivery.send.run();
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
        private final boolean pacedChat;
        private int sent;

        private Batch(String id, int total, long queuedAt, boolean pacedChat) {
            this.id = id;
            this.total = total;
            this.queuedAt = queuedAt;
            this.pacedChat = pacedChat;
        }
    }

    private record Delivery(Object connection, Runnable send, Batch batch) {}
}
