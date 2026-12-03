package dev.krypt04mcg.fragment;

import dev.krypt04mcg.model.Fragment;
import dev.krypt04mcg.util.Base64Url;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

public final class FragmentService {
    // 32 hex digits for the ID, then two two-digit fields and Base64URL data.
    static final int CHUNK = 216;
    private static final Pattern LINE = Pattern.compile(
            "([0-9a-f]{32}) ([0-9]{2}) ([0-9]{2}) ([A-Za-z0-9_-]{1," + CHUNK + "})");

    public List<String> fragment(byte[] packet) {
        if (packet.length == 0 || packet.length > ChatTransferLimits.MAX_PACKET_BYTES) {
            throw new IllegalArgumentException("Invalid chat packet size");
        }
        UUID uuid = UUID.randomUUID();
        String id = HexFormat.of().toHexDigits(uuid.getMostSignificantBits())
                + HexFormat.of().toHexDigits(uuid.getLeastSignificantBits());
        String encoded = Base64Url.encode(packet);
        int total = (encoded.length() + CHUNK - 1) / CHUNK;
        List<String> lines = new ArrayList<>(total);
        for (int index = 0; index < total; index++) {
            int start = index * CHUNK;
            lines.add(id + " " + field(index) + " " + field(total) + " "
                    + encoded.substring(start, Math.min(start + CHUNK, encoded.length())));
        }
        return lines;
    }

    public Fragment parse(String line) {
        if (line == null || line.length() > ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH) return null;
        var match = LINE.matcher(line);
        if (!match.matches()) return null;
        int index = Integer.parseInt(match.group(2));
        int total = Integer.parseInt(match.group(3));
        String payload = match.group(4);
        if (index >= total || total > ChatTransferLimits.MAX_FRAGMENTS
                || (index + 1 < total && payload.length() != CHUNK)) return null;
        return new Fragment(match.group(1), index, total, payload);
    }

    private static String field(int number) {
        return number < 10 ? "0" + number : Integer.toString(number);
    }
}
