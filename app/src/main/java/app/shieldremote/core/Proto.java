package app.shieldremote.core;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Minimal protobuf encoder/decoder: just enough for the Android TV Remote v2 protocol. */
public final class Proto {
    private Proto() {}

    /** Builds one protobuf message. */
    public static final class Writer {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        /** Always writes the field (proto2 required fields). */
        public Writer varint(int field, long value) {
            tag(field, 0);
            raw(out, value);
            return this;
        }

        /** proto3 style: zero values are omitted. */
        public Writer int32(int field, long value) {
            return value == 0 ? this : varint(field, value);
        }

        public Writer bytes(int field, byte[] b) {
            tag(field, 2);
            raw(out, b.length);
            out.write(b, 0, b.length);
            return this;
        }

        public Writer string(int field, String s) {
            return bytes(field, s.getBytes(StandardCharsets.UTF_8));
        }

        public Writer msg(int field, Writer inner) {
            return bytes(field, inner.toByteArray());
        }

        private void tag(int field, int wireType) {
            raw(out, ((long) field << 3) | wireType);
        }

        public byte[] toByteArray() {
            return out.toByteArray();
        }
    }

    private static void raw(OutputStream out, long v) {
        try {
            while ((v & ~0x7FL) != 0) {
                out.write((int) ((v & 0x7F) | 0x80));
                v >>>= 7;
            }
            out.write((int) v);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A parsed message: field number to the list of values (Long for varints, byte[] for length-delimited). */
    public static final class Msg {
        private final Map<Integer, List<Object>> fields = new HashMap<>();

        public static Msg parse(byte[] b) throws IOException {
            Msg m = new Msg();
            int[] pos = {0};
            while (pos[0] < b.length) {
                long key = readVarint(b, pos);
                int field = (int) (key >>> 3);
                int wt = (int) (key & 7);
                Object val;
                switch (wt) {
                    case 0:
                        val = readVarint(b, pos);
                        break;
                    case 1:
                        pos[0] += 8;
                        continue;
                    case 2: {
                        int len = (int) readVarint(b, pos);
                        if (len < 0 || pos[0] + len > b.length) throw new IOException("Bad length");
                        byte[] v = new byte[len];
                        System.arraycopy(b, pos[0], v, 0, len);
                        pos[0] += len;
                        val = v;
                        break;
                    }
                    case 5:
                        pos[0] += 4;
                        continue;
                    default:
                        throw new IOException("Unsupported wire type " + wt);
                }
                List<Object> list = m.fields.get(field);
                if (list == null) {
                    list = new ArrayList<>();
                    m.fields.put(field, list);
                }
                list.add(val);
            }
            if (pos[0] > b.length) throw new IOException("Truncated message");
            return m;
        }

        public boolean has(int field) {
            return fields.containsKey(field);
        }

        private Object last(int field) {
            List<Object> l = fields.get(field);
            return l == null ? null : l.get(l.size() - 1);
        }

        public long getLong(int field, long def) {
            Object o = last(field);
            return o instanceof Long ? (Long) o : def;
        }

        public int getInt(int field) {
            return (int) getLong(field, 0);
        }

        public byte[] getBytes(int field) {
            Object o = last(field);
            return o instanceof byte[] ? (byte[]) o : new byte[0];
        }

        public String getString(int field) {
            return new String(getBytes(field), StandardCharsets.UTF_8);
        }

        public Msg getMsg(int field) throws IOException {
            return parse(getBytes(field));
        }
    }

    private static long readVarint(byte[] b, int[] pos) throws IOException {
        long result = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (pos[0] >= b.length) throw new IOException("Truncated varint");
            int x = b[pos[0]++] & 0xFF;
            result |= (long) (x & 0x7F) << shift;
            if ((x & 0x80) == 0) return result;
        }
        throw new IOException("Varint too long");
    }

    /** Writes a message prefixed with its varint length. */
    public static void writeDelimited(OutputStream out, byte[] msg) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(msg.length + 5);
        raw(buf, msg.length);
        buf.write(msg, 0, msg.length);
        out.write(buf.toByteArray());
        out.flush();
    }

    /** Reads one varint-length-prefixed message. */
    public static byte[] readDelimited(InputStream in) throws IOException {
        long len = 0;
        for (int shift = 0; ; shift += 7) {
            int x = in.read();
            if (x < 0) throw new EOFException("Connection closed");
            len |= (long) (x & 0x7F) << shift;
            if ((x & 0x80) == 0) break;
            if (shift > 28) throw new IOException("Bad length prefix");
        }
        if (len > 1 << 20) throw new IOException("Message too large");
        byte[] b = new byte[(int) len];
        int off = 0;
        while (off < b.length) {
            int r = in.read(b, off, b.length - off);
            if (r < 0) throw new EOFException("Connection closed");
            off += r;
        }
        return b;
    }
}
