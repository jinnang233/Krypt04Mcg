package dev.krypt04mcg.chat;

import com.google.gson.Gson;
import com.google.gson.JsonDeserializationContext;
import com.google.gson.JsonDeserializer;
import com.google.gson.JsonElement;
import com.google.gson.annotations.JsonAdapter;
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

/** Keeps live direct and group conversations. Only direct conversations can be persisted. */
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

    public ChatConversationStore() {
        this.historyFile = null;
        this.enabled = () -> true;
        this.sensitiveFiles = null;
    }

    public ChatConversationStore(Path root) {
        this(root, true);
    }

    public ChatConversationStore(Path root, boolean enabled) {
        this(root, () -> enabled);
    }

    public ChatConversationStore(Path root, BooleanSupplier enabled) {
        this.historyFile = root.resolve("cache").resolve("conversations.json");
        this.enabled = enabled;
        this.sensitiveFiles = new SensitiveFileStore(root);
        load();
    }

    public synchronized void incoming(String player, String message) {
        record(player, message, false, false, null);
    }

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

    public synchronized List<Entry> messagesFor(String player) {
        return messagesForTarget(player, false);
    }

    public synchronized List<Entry> messagesForGroup(String group) {
        return messagesForTarget(group, true);
    }

    public synchronized List<String> peers() {
        return targets(false);
    }

    public synchronized List<String> groups() {
        return targets(true);
    }

    private List<Entry> messagesForTarget(String target, boolean group) {
        return entries.stream()
                .filter(entry -> entry.group() == group)
                .filter(entry -> entry.target().equalsIgnoreCase(target))
                .toList();
    }

    private List<String> targets(boolean group) {
        Set<String> targets = new LinkedHashSet<>();
        entries.stream()
                .filter(entry -> entry.group() == group)
                .sorted(Comparator.comparing(Entry::createdAt))
                .forEach(entry -> targets.add(entry.target()));
        return List.copyOf(targets);
    }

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
                // Protect older plaintext history without loading it into the current session.
                if (legacyPlaintext) {
                    sensitiveFiles.writeString(historyFile, Files.readString(historyFile, StandardCharsets.UTF_8));
                }
                return;
            }
            loaded = true;
            List<Entry> savedEntries = gson.fromJson(sensitiveFiles.readString(historyFile), ENTRIES_TYPE);
            if (savedEntries != null) {
                List<Entry> history = savedEntries.stream()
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

    private void trim() {
        while (entries.size() > MAX_MESSAGES) {
            entries.removeFirst();
        }
    }

    // Minecraft 1.19.1 and 1.19.2 ship Gson 2.8.9, which cannot populate record fields.
    @JsonAdapter(EntryDeserializer.class)
    public record Entry(String target, String message, boolean outgoing, Instant createdAt, boolean group, String author) {
        private boolean isValid() {
            return target != null && !target.isBlank()
                    && message != null && !message.isBlank()
                    && createdAt != null;
        }
    }

    private static final class EntryDeserializer implements JsonDeserializer<Entry> {
        @Override
        public Entry deserialize(JsonElement json, Type type, JsonDeserializationContext context) {
            var fields = json.getAsJsonObject();
            return new Entry(
                    context.deserialize(fields.get("target"), String.class),
                    context.deserialize(fields.get("message"), String.class),
                    Boolean.TRUE.equals(context.deserialize(fields.get("outgoing"), Boolean.class)),
                    context.deserialize(fields.get("createdAt"), Instant.class),
                    Boolean.TRUE.equals(context.deserialize(fields.get("group"), Boolean.class)),
                    context.deserialize(fields.get("author"), String.class));
        }
    }
}
