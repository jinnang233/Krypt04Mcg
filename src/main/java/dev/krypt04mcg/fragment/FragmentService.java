package dev.krypt04mcg.fragment;

import dev.krypt04mcg.model.Fragment;
import dev.krypt04mcg.util.Base64Url;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

public final class FragmentService {
    private final int maxLineLength;
    private final int maxFragments;
    private final int width;
    private final Pattern linePattern;
    private final int chunk;
    private final int maxPacketBytes;

    public FragmentService() {
        this(ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH - 1, ChatTransferLimits.MAX_PACKET_BYTES);
    }

    public FragmentService(int maxLineLength, int maxPacketBytes) {
        this(maxLineLength, maxPacketBytes, ChatTransferLimits.MAX_FRAGMENTS);
    }

    FragmentService(int maxLineLength, int maxPacketBytes, int maxFragments) {
        this.maxLineLength = maxLineLength;
        this.maxFragments = maxFragments;
        this.width = ChatTransferLimits.fieldWidth(maxFragments);
        int header = ChatTransferLimits.headerLength(maxFragments);
        if (maxLineLength <= header) throw new IllegalArgumentException("No room for fragment data");
        this.chunk = maxLineLength - header;
        this.maxPacketBytes = maxPacketBytes;
        String field = " ([0-9]{" + width + "})";
        linePattern = Pattern.compile("([0-9a-f]{" + ChatTransferLimits.ID_LENGTH + "})"
                + field + field + " ([A-Za-z0-9_-]+)");
    }

    public List<String> fragment(byte[] packet) {
        if (packet.length == 0 || packet.length > maxPacketBytes) {
            throw new IllegalArgumentException("Invalid chat packet size");
        }
        UUID uuid = UUID.randomUUID();
        String id = HexFormat.of().toHexDigits(uuid.getMostSignificantBits())
                + HexFormat.of().toHexDigits(uuid.getLeastSignificantBits());
        String encoded = Base64Url.encode(packet);
        int total = Math.ceilDiv(encoded.length(), chunk);
        if (total > maxFragments) throw new IllegalArgumentException("Too many fragments");
        List<String> lines = new ArrayList<>(total);
        for (int index = 0; index < total; index++) {
            int start = index * chunk;
            lines.add(id + " " + field(index) + " " + field(total) + " "
                    + encoded.substring(start, Math.min(start + chunk, encoded.length())));
        }
        return lines;
    }

    public Fragment parse(String line) {
        if (line == null || line.length() > maxLineLength) return null;
        var match = linePattern.matcher(line);
        if (!match.matches()) return null;
        long index = Long.parseLong(match.group(2));
        long total = Long.parseLong(match.group(3));
        String payload = match.group(4);
        if (index >= total || total > maxFragments
                || (index + 1 < total && payload.length() != chunk)) return null;
        return new Fragment(match.group(1), (int) index, (int) total, payload);
    }

    private String field(int number) {
        String digits = Integer.toString(number);
        return "0".repeat(width - digits.length()) + digits;
    }
}
