package dev.krypt04mcg.chat;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import dev.krypt04mcg.util.JsonSupport;
import dev.krypt04mcg.util.SensitiveFileStore;

import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;

public final class ChatConversationStore {
    private static final int MAX_MESSAGES = 300;
    private static final Type ENTRIES_TYPE = new TypeToken<List<Entry>>() {
    }.getType();

    private final List<Entry> entries = new ArrayList<>();
    private final Gson gson = JsonSupport.prettyGson();
    private final Path historyFile;
    private final BooleanSupplier enabled;
    private final SensitiveFileStore sensitiveFiles;
    private boolean loaded;

    /**
     * Creates a chat conversation store with the supplied dependencies and initial state.
     */
    public ChatConversationStore() {
        this.historyFile = null;
        this.enabled = () -> true;
        this.sensitiveFiles = null;
    }

    /**
     * Creates a chat conversation store with the supplied dependencies and initial state.
     *
     * @param root the account or configuration storage root
     */
    public ChatConversationStore(Path root) {
        this(root, true);
    }

    /**
     * Creates a chat conversation store with the supplied dependencies and initial state.
     *
     * @param root the account or configuration storage root
     * @param enabled the enabled supplied to this operation
     */
    public ChatConversationStore(Path root, boolean enabled) {
        this(root, () -> enabled);
    }

    /**
     * Creates a chat conversation store with the supplied dependencies and initial state.
     *
     * @param root the account or configuration storage root
     * @param enabled the enabled supplied to this operation
     */
    public ChatConversationStore(Path root, BooleanSupplier enabled) {
        this.historyFile = root.resolve("cache").resolve("conversations.json");
        this.enabled = enabled;
        this.sensitiveFiles = new SensitiveFileStore(root);
        load();
    }

    /**
     * Performs the incoming operation for the encrypted conversation history.
     *
     * @param player the player supplied to this operation
     * @param message the message supplied to this operation
     */
    public synchronized void incoming(String player, String message) {
        record(player, message, false, false, null);
    }

    /**
     * Performs the outgoing operation for the encrypted conversation history.
     *
     * @param player the player supplied to this operation
     * @param message the message supplied to this operation
     */
    public synchronized void outgoing(String player, String message) {
        record(player, message, true, false, null);
    }

    public synchronized void incomingGroup(String group, String author, String message) {
        record(group, message, false, true, author);
    }

    public synchronized void clearGroup() {
        entries.removeIf(Entry::group);
    }

    public synchronized void outgoingGroup(String group, String message) {
        record(group, message, true, true, null);
    }

    /**
     * Performs the messages for operation for the encrypted conversation history.
     *
     * @param player the player supplied to this operation
     * @return the result described above
     */
    public synchronized List<Entry> messagesFor(String player) {
        return messagesForTarget(player, false);
    }

    /**
     * Performs the messages for group operation for the encrypted conversation history.
     *
     * @param group the group supplied to this operation
     * @return the result described above
     */
    public synchronized List<Entry> messagesForGroup(String group) {
        return messagesForTarget(group, true);
    }

    /**
     * Performs the peers operation for the encrypted conversation history.
     *
     * @return the result described above
     */
    public synchronized List<String> peers() {
        return targets(false);
    }

    /**
     * Performs the groups operation for the encrypted conversation history.
     *
     * @return the result described above
     */
    public synchronized List<String> groups() {
        return targets(true);
    }

    /**
     * Performs the messages for target operation for the encrypted conversation history.
     *
     * @param target the target supplied to this operation
     * @param group the group supplied to this operation
     * @return the result described above
     */
    private List<Entry> messagesForTarget(String target, boolean group) {
        return entries.stream()
                .filter(entry -> entry.group() == group)
                .filter(entry -> entry.target().equalsIgnoreCase(target))
                .toList();
    }

    /**
     * Performs the targets operation for the encrypted conversation history.
     *
     * @param group the group supplied to this operation
     * @return the result described above
     */
    private List<String> targets(boolean group) {
        Set<String> targets = new LinkedHashSet<>();
        entries.stream()
                .filter(entry -> entry.group() == group)
                .sorted(Comparator.comparing(Entry::createdAt))
                .forEach(entry -> targets.add(entry.target()));
        return List.copyOf(targets);
    }

    /**
     * Performs the record operation for the encrypted conversation history.
     *
     * @param target the target supplied to this operation
     * @param message the message supplied to this operation
     * @param outgoing the outgoing supplied to this operation
     * @param group the group supplied to this operation
     * @param author the verified label for a received MLS message, or null
     */
    private void record(String target, String message, boolean outgoing, boolean group, String author) {
        // Live conversations remain available even when persistent history is disabled.
        load();
        if (target == null || target.isBlank() || message == null || message.isBlank()) {
            return;
        }
        entries.add(new Entry(target.trim(), message, outgoing, Instant.now(), group, author));
        trim();
        if (!group) save();
    }

    /**
     * Performs the load operation for the encrypted conversation history.
     */
    private void load() {
        if (loaded) {
            return;
        }
        if (historyFile == null || !Files.exists(historyFile)) {
            loaded = enabled.getAsBoolean();
            return;
        }
        try {
            boolean legacyPlaintext = !SensitiveFileStore.isEncrypted(historyFile);
            if (!enabled.getAsBoolean()) {
                if (legacyPlaintext) {
                    sensitiveFiles.writeString(historyFile, Files.readString(historyFile, StandardCharsets.UTF_8));
                }
                return;
            }
            loaded = true;
            List<Entry> loaded = gson.fromJson(sensitiveFiles.readString(historyFile), ENTRIES_TYPE);
            if (loaded != null) {
                List<Entry> history = loaded.stream()
                        .filter(Entry::isValid)
                        .toList();
                entries.addAll(0, history);
                trim();
            }
            if (legacyPlaintext) {
                save();
            }
        } catch (Exception ignored) {
            // A failed history read must not discard messages from this running session.
        }
    }

    /**
     * Performs the save operation for the encrypted conversation history.
     */
    private void save() {
        if (!enabled.getAsBoolean() || historyFile == null) {
            return;
        }
        try {
            sensitiveFiles.writeString(historyFile, gson.toJson(entries.stream().filter(entry -> !entry.group()).toList(), ENTRIES_TYPE));
        } catch (IOException ignored) {
            // Keep the in-memory conversation usable even if the cache file cannot be updated.
        }
    }

    /**
     * Performs the trim operation for the encrypted conversation history.
     */
    private void trim() {
        while (entries.size() > MAX_MESSAGES) {
            entries.removeFirst();
        }
    }

    public record Entry(String target, String message, boolean outgoing, Instant createdAt, boolean group, String author) {
        /**
         * Reports whether valid holds for the encrypted conversation history.
         *
         * @return whether the condition or operation described above succeeds
         */
        private boolean isValid() {
            return target != null && !target.isBlank()
                    && message != null && !message.isBlank()
                    && createdAt != null;
        }
    }
}
