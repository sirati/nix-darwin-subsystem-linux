package org.waycompose.ime;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/**
 * Pure-Java unit tests for {@link JsonUtil} (JSON escaping/parsing, integer
 * saturation, UTF-8/UTF-16 index conversion, and bounded line reading).
 */
public final class JsonUtilTest {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static void checkEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAIL: " + msg + " expected=" + expected + " actual=" + actual);
        }
    }

    private static void testQuote() {
        checkEq("\"\"", JsonUtil.quote(null), "quote null");
        checkEq("\"hello\"", JsonUtil.quote("hello"), "quote ascii");
        checkEq("\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0000\\u001f\"",
                JsonUtil.quote("a\"b\\c\n\r\t\b\f\0\u001f"), "quote escapes and controls");

        // Valid surrogate pair (U+1F600 grinning face) preserved intact.
        String emoji = "\uD83D\uDE00";
        checkEq("\"" + emoji + "\"", JsonUtil.quote(emoji), "quote valid surrogate pair");

        // Lone surrogates replaced with U+FFFD escape.
        checkEq("\"a\\ufffdb\"", JsonUtil.quote("a\uD800b"), "quote lone high surrogate");
        checkEq("\"a\\ufffdb\"", JsonUtil.quote("a\uDC00b"), "quote lone low surrogate");
        checkEq("\"\\ufffd\"", JsonUtil.quote("\uD83D"), "quote trailing lone high surrogate");
    }

    private static void testParseValid() {
        Map<String, Object> obj = JsonUtil.parseObject(
                "{\"op\":\"preedit\",\"text\":\"hello \\\"world\\\" \\uD83D\\uDE00\","
                        + "\"cursor_begin\":1,\"cursor_end\":5,\"show\":true,\"extra\":{\"nested\":[1,2,\"x\"]}}");
        check(obj != null, "parse valid object");
        checkEq("preedit", JsonUtil.getString(obj, "op", null), "op");
        checkEq("hello \"world\" \uD83D\uDE00", JsonUtil.getString(obj, "text", null), "text with surrogate pair");
        checkEq(1, JsonUtil.getInt(obj, "cursor_begin", -1), "cursor_begin");
        checkEq(5, JsonUtil.getInt(obj, "cursor_end", -1), "cursor_end");
        checkEq(true, JsonUtil.getBool(obj, "show", false), "show");

        Map<String, Object> empty = JsonUtil.parseObject("  {  }  ");
        check(empty != null && empty.isEmpty(), "parse empty object");

        // Lone surrogate in unicode escape becomes U+FFFD instead of unpaired UTF-16.
        Map<String, Object> lone = JsonUtil.parseObject("{\"text\":\"\\uD800x\\uDC00\"}");
        check(lone != null, "parse lone surrogate escapes");
        checkEq("\uFFFDx\uFFFD", JsonUtil.getString(lone, "text", null), "lone surrogates normalized");
    }

    private static void testParseInvalidRejected() {
        String[] bad = {
            null,
            "",
            "[]",
            "{\"a\": }",
            "{\"a\": 1} trailing",
            "{\"a\": 1,}",
            "{\"a\": \"unterminated",
            "{\"a\": \"bad\\qescape\"}",
            "{\"a\": \"raw\nnewline\"}",
            "{\"a\": \"raw\0nul\"}",
            "{\"a\": \"\\u+041\"}",
            "{\"a\": \"\\u-001\"}",
            "{\"a\": \"\\u123g\"}",
            "{\"a\": -}",
            "{\"a\": 01}",
            "{\"a\": 1.}",
            "{\"a\": 1e}",
            "{\"a\": --1}",
            "{\"a\": [1, 2}",
            "{\"a\": [1, 2",
            "{\"a\": truex}",
        };
        for (String input : bad) {
            check(JsonUtil.parseObject(input) == null, "must reject invalid JSON: " + input);
        }

        // Deep nesting (> MAX_NESTING_DEPTH) rejected.
        StringBuilder deep = new StringBuilder("{\"a\":");
        for (int i = 0; i < 40; i++) deep.append('[');
        for (int i = 0; i < 40; i++) deep.append(']');
        deep.append('}');
        check(JsonUtil.parseObject(deep.toString()) == null, "must reject deep nesting");

        // Oversized line rejected.
        char[] big = new char[JsonUtil.MAX_LINE_BYTES + 16];
        Arrays.fill(big, 'a');
        check(JsonUtil.parseObject("{\"t\":\"" + new String(big) + "\"}") == null, "must reject oversized line");
    }

    private static void testIntSaturation() {
        Map<String, Object> obj = JsonUtil.parseObject(
                "{\"u32\":4294967296,\"i31\":2147483648,\"neg\":-999999999999,\"bigf\":1e30,\"negf\":-1e30,\"ok\":-1}");
        check(obj != null, "parse saturation numbers");
        checkEq(Integer.MAX_VALUE, JsonUtil.getInt(obj, "u32", 0), "2^32 must saturate, not wrap to 0");
        checkEq(Integer.MAX_VALUE, JsonUtil.getInt(obj, "i31", 0), "2^31 must saturate, not wrap to MIN_VALUE");
        checkEq(Integer.MIN_VALUE, JsonUtil.getInt(obj, "neg", 0), "huge negative must saturate to MIN_VALUE");
        checkEq(Integer.MAX_VALUE, JsonUtil.getInt(obj, "bigf", 0), "1e30 must saturate to MAX_VALUE");
        checkEq(Integer.MIN_VALUE, JsonUtil.getInt(obj, "negf", 0), "-1e30 must saturate to MIN_VALUE");
        checkEq(-1, JsonUtil.getInt(obj, "ok", 0), "-1 preserved");
    }

    private static void testUtf8Conversions() {
        // Empty and null surrounding text must return 0 (never targetBytes!).
        checkEq(0, JsonUtil.utf8BytesBeforeToUtf16Chars("", 5), "empty before -> 0");
        checkEq(0, JsonUtil.utf8BytesBeforeToUtf16Chars(null, 5), "null before -> 0");
        checkEq(0, JsonUtil.utf8BytesAfterToUtf16Chars("", 5), "empty after -> 0");
        checkEq(0, JsonUtil.utf8BytesAfterToUtf16Chars(null, 5), "null after -> 0");

        // ASCII + CJK (3 bytes) + Emoji (4 bytes, 2 UTF-16 chars).
        String s = "a\u4E2D\uD83D\uDE00b"; // bytes: 1 + 3 + 4 + 1 = 9
        checkEq(0, JsonUtil.utf8ByteOffsetToUtf16Index(s, 0), "offset 0");
        checkEq(1, JsonUtil.utf8ByteOffsetToUtf16Index(s, 1), "offset 1");
        checkEq(1, JsonUtil.utf8ByteOffsetToUtf16Index(s, 3), "offset mid-CJK clamps before");
        checkEq(2, JsonUtil.utf8ByteOffsetToUtf16Index(s, 4), "offset after CJK");
        checkEq(4, JsonUtil.utf8ByteOffsetToUtf16Index(s, 8), "offset after emoji (2 UTF-16 chars)");
        checkEq(5, JsonUtil.utf8ByteOffsetToUtf16Index(s, 9), "offset end");
        checkEq(5, JsonUtil.utf8ByteOffsetToUtf16Index(s, Integer.MAX_VALUE), "offset MAX_VALUE no overflow");

        checkEq(1, JsonUtil.utf8BytesBeforeToUtf16Chars(s, 1), "before 1 byte -> 'b'");
        checkEq(3, JsonUtil.utf8BytesBeforeToUtf16Chars(s, 5), "before 5 bytes -> emoji + 'b'");
        checkEq(4, JsonUtil.utf8BytesBeforeToUtf16Chars(s, 8), "before 8 bytes -> CJK + emoji + 'b'");
        checkEq(5, JsonUtil.utf8BytesBeforeToUtf16Chars(s, Integer.MAX_VALUE), "before MAX_VALUE");

        checkEq(1, JsonUtil.utf8BytesAfterToUtf16Chars(s, 1), "after 1 byte -> 'a'");
        checkEq(2, JsonUtil.utf8BytesAfterToUtf16Chars(s, 4), "after 4 bytes -> 'a' + CJK");
        checkEq(4, JsonUtil.utf8BytesAfterToUtf16Chars(s, 8), "after 8 bytes -> 'a' + CJK + emoji");
        checkEq(5, JsonUtil.utf8BytesAfterToUtf16Chars(s, Integer.MAX_VALUE), "after MAX_VALUE");

        checkEq("ab", JsonUtil.stripNul("a\0b\0"), "stripNul removes NULs");
    }

    private static void testBoundedLineReader() throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        raw.write("{\"op\":\"done\"}\n".getBytes(StandardCharsets.UTF_8));
        raw.write("{\"op\":\"commit\",\"text\":\"crlf\"}\r\n".getBytes(StandardCharsets.UTF_8));
        // Oversized line (100KB) must be silently discarded without OOM.
        byte[] big = new byte[100_000];
        Arrays.fill(big, (byte) 'x');
        raw.write(big);
        raw.write('\n');
        // Valid line right after oversized line must still be read intact.
        raw.write("{\"op\":\"commit\",\"text\":\"after-big-\u4E2D\uD83D\uDE00\"}\n".getBytes(StandardCharsets.UTF_8));
        // Final line without trailing newline.
        raw.write("{\"op\":\"show_bar\",\"show\":true}".getBytes(StandardCharsets.UTF_8));

        JsonUtil.BoundedLineReader reader = new JsonUtil.BoundedLineReader(
                new ByteArrayInputStream(raw.toByteArray()), JsonUtil.MAX_LINE_BYTES);
        checkEq("{\"op\":\"done\"}", reader.readLine(), "line 1");
        checkEq("{\"op\":\"commit\",\"text\":\"crlf\"}", reader.readLine(), "line 2 crlf stripped");
        checkEq("{\"op\":\"commit\",\"text\":\"after-big-\u4E2D\uD83D\uDE00\"}", reader.readLine(),
                "line 3 after discarded oversized line");
        checkEq("{\"op\":\"show_bar\",\"show\":true}", reader.readLine(), "line 4 EOF without newline");
        checkEq(null, reader.readLine(), "EOF returns null");

        // Oversized line at EOF without newline returns null without OOM.
        JsonUtil.BoundedLineReader eofBig = new JsonUtil.BoundedLineReader(
                new ByteArrayInputStream(big), 1024);
        checkEq(null, eofBig.readLine(), "oversized EOF returns null");
    }

    public static void main(String[] args) throws Exception {
        testQuote();
        testParseValid();
        testParseInvalidRejected();
        testIntSaturation();
        testUtf8Conversions();
        testBoundedLineReader();
        System.out.println("JsonUtilTest: ALL PASSED");
    }
}
