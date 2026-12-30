package org.waycompose.ime;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Minimal, zero-dependency JSON encoder/decoder and bounded line reader for
 * the newline-delimited Waycompose Android IME IPC protocol.
 */
final class JsonUtil {
    static final int MAX_LINE_BYTES = 65536;
    static final int MAX_DELETE_SURROUNDING_BYTES = 16384;
    private static final int MAX_NESTING_DEPTH = 32;
    private static final int MAX_OBJECT_KEYS = 64;
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final Object PARSE_ERROR = new Object();

    private JsonUtil() {}

    static String quote(String s) {
        if (s == null) {
            return "\"\"";
        }
        final int len = s.length();
        StringBuilder sb = new StringBuilder(len + 8);
        sb.append('"');
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        appendUnicodeEscape(sb, c);
                    } else if (Character.isHighSurrogate(c)) {
                        if (i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1))) {
                            sb.append(c);
                            sb.append(s.charAt(++i));
                        } else {
                            sb.append("\\ufffd");
                        }
                    } else if (Character.isLowSurrogate(c)) {
                        sb.append("\\ufffd");
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static void appendUnicodeEscape(StringBuilder sb, char c) {
        sb.append("\\u");
        sb.append(HEX[(c >>> 12) & 0xF]);
        sb.append(HEX[(c >>> 8) & 0xF]);
        sb.append(HEX[(c >>> 4) & 0xF]);
        sb.append(HEX[c & 0xF]);
    }

    static String encodeEnable(String pkg, int inputType, int imeOptions,
                               int x, int y, int w, int h) {
        return "{\"op\":\"enable\",\"package\":" + quote(pkg != null ? pkg : "")
                + ",\"input_type\":" + inputType
                + ",\"ime_options\":" + imeOptions
                + ",\"x\":" + x
                + ",\"y\":" + y
                + ",\"w\":" + w
                + ",\"h\":" + h
                + "}\n";
    }

    static String encodeCursor(int x, int y, int w, int h) {
        return "{\"op\":\"cursor\",\"x\":" + x
                + ",\"y\":" + y
                + ",\"w\":" + w
                + ",\"h\":" + h
                + "}\n";
    }

    static String encodeDisable() {
        return "{\"op\":\"disable\"}\n";
    }

    /**
     * Converts a UTF-8 byte offset within {@code s} into a UTF-16 char index,
     * clamped safely to {@code [0, s.length()]}.
     */
    static int utf8ByteOffsetToUtf16Index(String s, int byteOffset) {
        if (s == null || s.isEmpty() || byteOffset <= 0) {
            return 0;
        }
        int bytes = 0;
        int i = 0;
        final int len = s.length();
        while (i < len && bytes < byteOffset) {
            int cp = s.codePointAt(i);
            int cpBytes = utf8Length(cp);
            if (cpBytes > byteOffset - bytes) {
                break;
            }
            bytes += cpBytes;
            i += Character.charCount(cp);
        }
        return i;
    }

    /**
     * Counts how many trailing UTF-16 chars of {@code textBefore} occupy at most
     * {@code targetBytes} UTF-8 bytes.
     */
    static int utf8BytesBeforeToUtf16Chars(CharSequence textBefore, int targetBytes) {
        if (targetBytes <= 0 || textBefore == null || textBefore.length() == 0) {
            return 0;
        }
        int bytes = 0;
        int chars = 0;
        int i = textBefore.length();
        while (i > 0 && bytes < targetBytes) {
            int cp = Character.codePointBefore(textBefore, i);
            int cpChars = Character.charCount(cp);
            int cpBytes = utf8Length(cp);
            if (cpBytes > targetBytes - bytes && chars > 0) {
                break;
            }
            bytes += cpBytes;
            chars += cpChars;
            i -= cpChars;
        }
        return chars;
    }

    /**
     * Counts how many leading UTF-16 chars of {@code textAfter} occupy at most
     * {@code targetBytes} UTF-8 bytes.
     */
    static int utf8BytesAfterToUtf16Chars(CharSequence textAfter, int targetBytes) {
        if (targetBytes <= 0 || textAfter == null || textAfter.length() == 0) {
            return 0;
        }
        int bytes = 0;
        int chars = 0;
        int i = 0;
        int len = textAfter.length();
        while (i < len && bytes < targetBytes) {
            int cp = Character.codePointAt(textAfter, i);
            int cpChars = Character.charCount(cp);
            int cpBytes = utf8Length(cp);
            if (cpBytes > targetBytes - bytes && chars > 0) {
                break;
            }
            bytes += cpBytes;
            chars += cpChars;
            i += cpChars;
        }
        return chars;
    }

    private static int utf8Length(int codePoint) {
        if (codePoint <= 0x7F) return 1;
        if (codePoint <= 0x7FF) return 2;
        if (codePoint <= 0xFFFF) return 3;
        return 4;
    }

    static int clamp(int value, int min, int max) {
        if (value < min) return min;
        if (value > max) return max;
        return value;
    }

    static String stripNul(String s) {
        if (s == null || s.indexOf('\0') < 0) {
            return s;
        }
        return s.replace("\0", "");
    }

    /**
     * Reads newline-delimited UTF-8 lines from an {@link InputStream} with a strict
     * per-line byte ceiling. Oversized lines are discarded up to the next newline
     * without unbounded heap allocation.
     */
    static final class BoundedLineReader {
        private final InputStream mIn;
        private final int mMaxLineBytes;
        private final byte[] mBuf = new byte[4096];
        private int mBufPos;
        private int mBufLen;
        private final ByteArrayOutputStream mLine = new ByteArrayOutputStream(256);
        private boolean mDiscarding;
        private boolean mEof;

        BoundedLineReader(InputStream in, int maxLineBytes) {
            mIn = in;
            mMaxLineBytes = Math.max(1, maxLineBytes);
        }

        String readLine() throws IOException {
            while (true) {
                if (mBufPos >= mBufLen) {
                    if (mEof) {
                        return null;
                    }
                    int n = mIn.read(mBuf);
                    if (n < 0) {
                        mEof = true;
                        if (!mDiscarding && mLine.size() > 0) {
                            return finishLine();
                        }
                        mLine.reset();
                        mDiscarding = false;
                        return null;
                    }
                    mBufPos = 0;
                    mBufLen = n;
                }

                int nl = -1;
                for (int i = mBufPos; i < mBufLen; i++) {
                    if (mBuf[i] == '\n') {
                        nl = i;
                        break;
                    }
                }

                int segEnd = (nl >= 0) ? nl : mBufLen;
                int segLen = segEnd - mBufPos;

                if (!mDiscarding) {
                    if (segLen > mMaxLineBytes - mLine.size()) {
                        mLine.reset();
                        mDiscarding = true;
                    } else if (segLen > 0) {
                        mLine.write(mBuf, mBufPos, segLen);
                    }
                }

                if (nl >= 0) {
                    mBufPos = nl + 1;
                    if (mDiscarding) {
                        mDiscarding = false;
                        mLine.reset();
                        continue;
                    }
                    return finishLine();
                } else {
                    mBufPos = mBufLen;
                }
            }
        }

        private String finishLine() {
            byte[] data = mLine.toByteArray();
            mLine.reset();
            int len = data.length;
            if (len > 0 && data[len - 1] == '\r') {
                len--;
            }
            return new String(data, 0, len, StandardCharsets.UTF_8);
        }
    }

    /**
     * Parses a flat JSON object whose values are strings, numbers, booleans, or null.
     */
    static Map<String, Object> parseObject(String line) {
        if (line == null || line.isEmpty() || line.length() > MAX_LINE_BYTES) {
            return null;
        }
        Parser p = new Parser(line);
        return p.parseObject();
    }

    static String getString(Map<String, Object> obj, String key, String defVal) {
        if (obj == null) return defVal;
        Object v = obj.get(key);
        return (v instanceof String) ? (String) v : defVal;
    }

    static int getInt(Map<String, Object> obj, String key, int defVal) {
        if (obj == null) return defVal;
        Object v = obj.get(key);
        if (v instanceof Long) {
            long lv = (Long) v;
            if (lv > Integer.MAX_VALUE) return Integer.MAX_VALUE;
            if (lv < Integer.MIN_VALUE) return Integer.MIN_VALUE;
            return (int) lv;
        }
        if (v instanceof Integer) {
            return (Integer) v;
        }
        if (v instanceof Double) {
            double dv = (Double) v;
            if (!Double.isFinite(dv)) return defVal;
            if (dv >= Integer.MAX_VALUE) return Integer.MAX_VALUE;
            if (dv <= Integer.MIN_VALUE) return Integer.MIN_VALUE;
            return (int) dv;
        }
        if (v instanceof Number) {
            long lv = ((Number) v).longValue();
            if (lv > Integer.MAX_VALUE) return Integer.MAX_VALUE;
            if (lv < Integer.MIN_VALUE) return Integer.MIN_VALUE;
            return (int) lv;
        }
        return defVal;
    }

    static boolean getBool(Map<String, Object> obj, String key, boolean defVal) {
        if (obj == null) return defVal;
        Object v = obj.get(key);
        if (v instanceof Boolean) {
            return (Boolean) v;
        }
        return defVal;
    }

    static byte[] toUtf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    private static final class Parser {
        private final String src;
        private int pos;

        Parser(String src) {
            this.src = src;
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Map<String, Object> parseObject() {
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != '{') {
                return null;
            }
            pos++;
            Map<String, Object> map = new HashMap<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') {
                pos++;
                skipWs();
                return (pos == src.length()) ? map : null;
            }
            int keys = 0;
            while (pos < src.length()) {
                if (++keys > MAX_OBJECT_KEYS) return null;
                skipWs();
                String key = parseString();
                if (key == null) return null;
                skipWs();
                if (pos >= src.length() || src.charAt(pos) != ':') return null;
                pos++;
                skipWs();
                Object val = parseValue();
                if (val == PARSE_ERROR) return null;
                map.put(key, val);
                skipWs();
                if (pos >= src.length()) return null;
                char sep = src.charAt(pos);
                if (sep == ',') {
                    pos++;
                } else if (sep == '}') {
                    pos++;
                    skipWs();
                    return (pos == src.length()) ? map : null;
                } else {
                    return null;
                }
            }
            return null;
        }

        private Object parseValue() {
            skipWs();
            if (pos >= src.length()) return PARSE_ERROR;
            char c = src.charAt(pos);
            if (c == '"') {
                String s = parseString();
                return (s != null) ? s : PARSE_ERROR;
            } else if (c == 't' && src.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            } else if (c == 'f' && src.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            } else if (c == 'n' && src.startsWith("null", pos)) {
                pos += 4;
                return null;
            } else if (c == '-' || (c >= '0' && c <= '9')) {
                return parseNumber();
            } else if (c == '{' || c == '[') {
                return skipComposite() ? null : PARSE_ERROR;
            }
            return PARSE_ERROR;
        }

        private boolean skipComposite() {
            char[] stack = new char[MAX_NESTING_DEPTH];
            int depth = 0;
            boolean inStr = false;
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (inStr) {
                    if (c < 0x20) {
                        return false;
                    }
                    if (c == '\\') {
                        if (pos >= src.length()) return false;
                        pos++;
                    } else if (c == '"') {
                        inStr = false;
                    }
                } else {
                    if (c == '"') {
                        inStr = true;
                    } else if (c == '{' || c == '[') {
                        if (depth >= MAX_NESTING_DEPTH) return false;
                        stack[depth++] = (c == '{') ? '}' : ']';
                    } else if (c == '}' || c == ']') {
                        if (depth <= 0 || stack[--depth] != c) return false;
                        if (depth == 0) return true;
                    }
                }
            }
            return false;
        }

        private Object parseNumber() {
            int start = pos;
            final int len = src.length();
            if (pos < len && src.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= len) return PARSE_ERROR;

            char first = src.charAt(pos);
            if (first == '0') {
                pos++;
                if (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    return PARSE_ERROR;
                }
            } else if (first >= '1' && first <= '9') {
                pos++;
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            } else {
                return PARSE_ERROR;
            }

            boolean isFloat = false;
            if (pos < len && src.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    return PARSE_ERROR;
                }
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            }

            if (pos < len && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < len && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    return PARSE_ERROR;
                }
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            }

            String num = src.substring(start, pos);
            try {
                if (!isFloat) {
                    try {
                        return Long.parseLong(num);
                    } catch (NumberFormatException overflow) {
                        double dv = Double.parseDouble(num);
                        return Double.isFinite(dv) ? Double.valueOf(dv) : PARSE_ERROR;
                    }
                }
                double dv = Double.parseDouble(num);
                return Double.isFinite(dv) ? Double.valueOf(dv) : PARSE_ERROR;
            } catch (NumberFormatException e) {
                return PARSE_ERROR;
            }
        }

        private int parseHex4() {
            if (pos + 4 > src.length()) return -1;
            int d0 = hexDigit(src.charAt(pos));
            int d1 = hexDigit(src.charAt(pos + 1));
            int d2 = hexDigit(src.charAt(pos + 2));
            int d3 = hexDigit(src.charAt(pos + 3));
            if ((d0 | d1 | d2 | d3) < 0) return -1;
            pos += 4;
            return (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
        }

        private String parseString() {
            if (pos >= src.length() || src.charAt(pos) != '"') return null;
            pos++;
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    return null;
                }
                if (c == '\\') {
                    if (pos >= src.length()) return null;
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u': {
                            int code = parseHex4();
                            if (code < 0) return null;
                            char ch = (char) code;
                            if (Character.isHighSurrogate(ch)) {
                                if (pos + 6 <= src.length()
                                        && src.charAt(pos) == '\\'
                                        && src.charAt(pos + 1) == 'u') {
                                    int saved = pos;
                                    pos += 2;
                                    int low = parseHex4();
                                    if (low >= 0 && Character.isLowSurrogate((char) low)) {
                                        sb.append(ch);
                                        sb.append((char) low);
                                    } else {
                                        pos = saved;
                                        sb.append('\uFFFD');
                                    }
                                } else {
                                    sb.append('\uFFFD');
                                }
                            } else if (Character.isLowSurrogate(ch)) {
                                sb.append('\uFFFD');
                            } else {
                                sb.append(ch);
                            }
                            break;
                        }
                        default:
                            return null;
                    }
                } else if (Character.isHighSurrogate(c)) {
                    if (pos < src.length() && Character.isLowSurrogate(src.charAt(pos))) {
                        sb.append(c);
                        sb.append(src.charAt(pos++));
                    } else {
                        sb.append('\uFFFD');
                    }
                } else if (Character.isLowSurrogate(c)) {
                    sb.append('\uFFFD');
                } else {
                    sb.append(c);
                }
            }
            return null;
        }
    }
}
