package org.waycompose.ime;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Minimal, zero-dependency JSON encoder/decoder for the newline-delimited
 * Waycompose Android IME IPC protocol.
 */
final class JsonUtil {
    private JsonUtil() {}

    static String quote(String s) {
        if (s == null) {
            return "\"\"";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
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
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        sb.append('"');
        return sb.toString();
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
            int cpBytes;
            if (cp <= 0x7F) {
                cpBytes = 1;
            } else if (cp <= 0x7FF) {
                cpBytes = 2;
            } else if (cp <= 0xFFFF) {
                cpBytes = 3;
            } else {
                cpBytes = 4;
            }
            if (bytes + cpBytes > byteOffset) {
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
        if (targetBytes <= 0) {
            return 0;
        }
        if (textBefore == null || textBefore.length() == 0) {
            return targetBytes;
        }
        int bytes = 0;
        int chars = 0;
        int i = textBefore.length();
        while (i > 0 && bytes < targetBytes) {
            int cp = Character.codePointBefore(textBefore, i);
            int cpChars = Character.charCount(cp);
            int cpBytes = utf8Length(cp);
            if (bytes + cpBytes > targetBytes && chars > 0) {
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
        if (targetBytes <= 0) {
            return 0;
        }
        if (textAfter == null || textAfter.length() == 0) {
            return targetBytes;
        }
        int bytes = 0;
        int chars = 0;
        int i = 0;
        int len = textAfter.length();
        while (i < len && bytes < targetBytes) {
            int cp = Character.codePointAt(textAfter, i);
            int cpChars = Character.charCount(cp);
            int cpBytes = utf8Length(cp);
            if (bytes + cpBytes > targetBytes && chars > 0) {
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

    /**
     * Parses a flat JSON object whose values are strings, numbers, booleans, or null.
     */
    static Map<String, Object> parseObject(String line) {
        if (line == null) {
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
        if (v instanceof Number) {
            return ((Number) v).intValue();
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
                return map;
            }
            while (pos < src.length()) {
                skipWs();
                String key = parseString();
                if (key == null) return null;
                skipWs();
                if (pos >= src.length() || src.charAt(pos) != ':') return null;
                pos++;
                skipWs();
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (pos >= src.length()) return null;
                char sep = src.charAt(pos);
                if (sep == ',') {
                    pos++;
                } else if (sep == '}') {
                    pos++;
                    return map;
                } else {
                    return null;
                }
            }
            return null;
        }

        private Object parseValue() {
            skipWs();
            if (pos >= src.length()) return null;
            char c = src.charAt(pos);
            if (c == '"') {
                return parseString();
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
                skipComposite();
                return null;
            }
            return null;
        }

        private void skipComposite() {
            int depth = 0;
            boolean inStr = false;
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (inStr) {
                    if (c == '\\' && pos < src.length()) {
                        pos++;
                    } else if (c == '"') {
                        inStr = false;
                    }
                } else {
                    if (c == '"') {
                        inStr = true;
                    } else if (c == '{' || c == '[') {
                        depth++;
                    } else if (c == '}' || c == ']') {
                        depth--;
                        if (depth <= 0) return;
                    }
                }
            }
        }

        private Number parseNumber() {
            int start = pos;
            if (pos < src.length() && src.charAt(pos) == '-') pos++;
            boolean isFloat = false;
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    isFloat = true;
                    pos++;
                } else {
                    break;
                }
            }
            String num = src.substring(start, pos);
            try {
                if (isFloat) {
                    return Double.parseDouble(num);
                }
                return Long.parseLong(num);
            } catch (NumberFormatException e) {
                return 0;
            }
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
                        case 'u':
                            if (pos + 4 > src.length()) return null;
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                return null;
                            }
                            break;
                        default:
                            sb.append(esc);
                            break;
                    }
                } else {
                    sb.append(c);
                }
            }
            return null;
        }
    }
}
