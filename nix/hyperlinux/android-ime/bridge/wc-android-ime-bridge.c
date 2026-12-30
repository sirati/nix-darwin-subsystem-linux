/*
 * wc-android-ime-bridge.c
 *
 * Lightweight, event-driven (poll(), 0.00% idle CPU) Wayland zwp_text_input_v3
 * + Waycompose .holes IME proxy bridge for org.waycompose.ime/.WaycomposeImeService.
 *
 * Protocol over Unix domain socket (--socket, default /dev/socket/waycompose-ime):
 *   Android -> Bridge (newline-delimited JSON):
 *     {"op":"enable","package":"...","input_type":N,"ime_options":N,"x":X,"y":Y,"w":W,"h":H}\n
 *     {"op":"cursor","x":X,"y":Y,"w":W,"h":H}\n
 *     {"op":"disable"}\n
 *
 *   Bridge -> Android (newline-delimited JSON):
 *     {"op":"delete_surrounding","before":B,"after":A}\n
 *     {"op":"commit","text":"..."}\n
 *     {"op":"preedit","text":"...","cursor_begin":B,"cursor_end":E}\n
 *     {"op":"done"}\n
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <wayland-client.h>

#include "text-input-unstable-v3-client-protocol.h"

#define DEFAULT_SOCKET_PATH "/dev/socket/waycompose-ime"
#define MAX_LINE_LEN 65536
#define MAX_OUTBUF_LEN 262144

/* Android InputType constants (android.text.InputType) */
#define ANDROID_TYPE_MASK_CLASS 0x0000000f
#define ANDROID_TYPE_MASK_VARIATION 0x00000ff0
#define ANDROID_TYPE_MASK_FLAGS 0x00fff000

#define ANDROID_TYPE_CLASS_TEXT 0x00000001
#define ANDROID_TYPE_CLASS_NUMBER 0x00000002
#define ANDROID_TYPE_CLASS_PHONE 0x00000003
#define ANDROID_TYPE_CLASS_DATETIME 0x00000004

#define ANDROID_TYPE_TEXT_VARIATION_URI 0x00000010
#define ANDROID_TYPE_TEXT_VARIATION_EMAIL_ADDRESS 0x00000020
#define ANDROID_TYPE_TEXT_VARIATION_PERSON_NAME 0x00000060
#define ANDROID_TYPE_TEXT_VARIATION_PASSWORD 0x00000080
#define ANDROID_TYPE_TEXT_VARIATION_VISIBLE_PASSWORD 0x00000090
#define ANDROID_TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS 0x000000d0
#define ANDROID_TYPE_TEXT_VARIATION_WEB_PASSWORD 0x000000e0

#define ANDROID_TYPE_NUMBER_VARIATION_PASSWORD 0x00000010
#define ANDROID_TYPE_DATETIME_VARIATION_DATE 0x00000010
#define ANDROID_TYPE_DATETIME_VARIATION_TIME 0x00000020

#define ANDROID_TYPE_TEXT_FLAG_CAP_CHARACTERS 0x00001000
#define ANDROID_TYPE_TEXT_FLAG_CAP_WORDS 0x00002000
#define ANDROID_TYPE_TEXT_FLAG_CAP_SENTENCES 0x00004000
#define ANDROID_TYPE_TEXT_FLAG_AUTO_CORRECT 0x00008000
#define ANDROID_TYPE_TEXT_FLAG_AUTO_COMPLETE 0x00010000
#define ANDROID_TYPE_TEXT_FLAG_MULTI_LINE 0x00020000

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* ---- Growable byte buffer ---- */

struct bytebuf {
    char *data;
    size_t len;
    size_t cap;
};

static void bb_free(struct bytebuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool bb_reserve(struct bytebuf *b, size_t extra) {
    if (extra > SIZE_MAX - b->len - 1) return false;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return true;
    size_t new_cap = b->cap ? b->cap : 256;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    char *p = realloc(b->data, new_cap);
    if (!p) return false;
    b->data = p;
    b->cap = new_cap;
    return true;
}

static bool bb_append(struct bytebuf *b, const void *src, size_t n) {
    if (!bb_reserve(b, n)) return false;
    if (n > 0) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return true;
}

static bool bb_append_str(struct bytebuf *b, const char *s) {
    return bb_append(b, s, strlen(s));
}

static bool bb_append_ch(struct bytebuf *b, char c) {
    return bb_append(b, &c, 1);
}

static void bb_consume(struct bytebuf *b, size_t n) {
    if (n >= b->len) {
        b->len = 0;
        if (b->data) b->data[0] = '\0';
        return;
    }
    memmove(b->data, b->data + n, b->len - n);
    b->len -= n;
    b->data[b->len] = '\0';
}

/* ---- JSON helpers ---- */

static bool json_append_quoted(struct bytebuf *b, const char *s) {
    if (!s) s = "";
    if (!bb_append_ch(b, '"')) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':
                if (!bb_append_str(b, "\\\"")) return false;
                break;
            case '\\':
                if (!bb_append_str(b, "\\\\")) return false;
                break;
            case '\b':
                if (!bb_append_str(b, "\\b")) return false;
                break;
            case '\f':
                if (!bb_append_str(b, "\\f")) return false;
                break;
            case '\n':
                if (!bb_append_str(b, "\\n")) return false;
                break;
            case '\r':
                if (!bb_append_str(b, "\\r")) return false;
                break;
            case '\t':
                if (!bb_append_str(b, "\\t")) return false;
                break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    if (n < 0 || !bb_append(b, esc, (size_t)n)) return false;
                } else {
                    if (!bb_append_ch(b, (char)c)) return false;
                }
                break;
        }
    }
    return bb_append_ch(b, '"');
}

static void json_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len) {
        char c = s[*pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            (*pos)++;
        } else {
            break;
        }
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex4(const char *s, size_t len, size_t *pos, uint32_t *out) {
    if (*pos + 4 > len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(s[*pos + (size_t)i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    *pos += 4;
    *out = v;
    return true;
}

static bool append_utf8_cp(struct bytebuf *b, uint32_t cp) {
    if (cp == 0 || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) return false;
    char buf[4];
    size_t n = 0;
    if (cp <= 0x7f) {
        buf[0] = (char)cp;
        n = 1;
    } else if (cp <= 0x7ff) {
        buf[0] = (char)(0xc0 | (cp >> 6));
        buf[1] = (char)(0x80 | (cp & 0x3f));
        n = 2;
    } else if (cp <= 0xffff) {
        buf[0] = (char)(0xe0 | (cp >> 12));
        buf[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        buf[2] = (char)(0x80 | (cp & 0x3f));
        n = 3;
    } else {
        buf[0] = (char)(0xf0 | (cp >> 18));
        buf[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
        buf[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
        buf[3] = (char)(0x80 | (cp & 0x3f));
        n = 4;
    }
    return bb_append(b, buf, n);
}

static bool json_parse_string(const char *s, size_t len, size_t *pos, struct bytebuf *out) {
    out->len = 0;
    if (out->data) out->data[0] = '\0';
    json_skip_ws(s, len, pos);
    if (*pos >= len || s[*pos] != '"') return false;
    (*pos)++;
    while (*pos < len) {
        char c = s[(*pos)++];
        if (c == '\0') return false;
        if (c == '"') {
            if (!out->data) {
                if (!bb_reserve(out, 0)) return false;
                out->data[0] = '\0';
            }
            return true;
        }
        if (c == '\\') {
            if (*pos >= len) return false;
            char esc = s[(*pos)++];
            switch (esc) {
                case '"': if (!bb_append_ch(out, '"')) return false; break;
                case '\\': if (!bb_append_ch(out, '\\')) return false; break;
                case '/': if (!bb_append_ch(out, '/')) return false; break;
                case 'b': if (!bb_append_ch(out, '\b')) return false; break;
                case 'f': if (!bb_append_ch(out, '\f')) return false; break;
                case 'n': if (!bb_append_ch(out, '\n')) return false; break;
                case 'r': if (!bb_append_ch(out, '\r')) return false; break;
                case 't': if (!bb_append_ch(out, '\t')) return false; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_hex4(s, len, pos, &u1)) return false;
                    if (u1 == 0) return false;
                    if (u1 >= 0xd800 && u1 <= 0xdbff) {
                        size_t saved_pos = *pos;
                        if (*pos + 2 <= len && s[*pos] == '\\' && s[*pos + 1] == 'u') {
                            *pos += 2;
                            uint32_t u2 = 0;
                            if (parse_hex4(s, len, pos, &u2) && u2 >= 0xdc00 && u2 <= 0xdfff) {
                                uint32_t cp = 0x10000 + (((u1 - 0xd800) << 10) | (u2 - 0xdc00));
                                if (!append_utf8_cp(out, cp)) return false;
                                break;
                            }
                            *pos = saved_pos;
                        }
                        if (!append_utf8_cp(out, 0xfffd)) return false;
                        break;
                    }
                    if (u1 >= 0xdc00 && u1 <= 0xdfff) {
                        if (!append_utf8_cp(out, 0xfffd)) return false;
                        break;
                    }
                    if (!append_utf8_cp(out, u1)) return false;
                    break;
                }
                default:
                    if (!bb_append_ch(out, esc)) return false;
                    break;
            }
        } else {
            if (!bb_append_ch(out, c)) return false;
        }
    }
    return false;
}

static bool json_parse_int64(const char *s, size_t len, size_t *pos, int64_t *out) {
    json_skip_ws(s, len, pos);
    if (*pos >= len) return false;
    size_t start = *pos;
    if (s[*pos] == '-') (*pos)++;
    if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return false;
    while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
    /* Skip fractional/exponent portion if float sent for integer field */
    if (*pos < len && (s[*pos] == '.' || s[*pos] == 'e' || s[*pos] == 'E')) {
        while (*pos < len && (
                   (s[*pos] >= '0' && s[*pos] <= '9') ||
                   s[*pos] == '.' || s[*pos] == 'e' || s[*pos] == 'E' ||
                   s[*pos] == '+' || s[*pos] == '-')) {
            (*pos)++;
        }
        char tmp[64];
        size_t n = *pos - start;
        if (n >= sizeof(tmp)) return false;
        memcpy(tmp, s + start, n);
        tmp[n] = '\0';
        char *endp = NULL;
        double d = strtod(tmp, &endp);
        if (endp != tmp + n || !isfinite(d)) return false;
        if (d >= (double)INT64_MAX) {
            *out = INT64_MAX;
        } else if (d <= (double)INT64_MIN) {
            *out = INT64_MIN;
        } else {
            *out = (int64_t)llround(d);
        }
        return true;
    }
    char tmp[32];
    size_t n = *pos - start;
    if (n >= sizeof(tmp)) return false;
    memcpy(tmp, s + start, n);
    tmp[n] = '\0';
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(tmp, &endp, 10);
    if (endp != tmp + n) return false;
    *out = (int64_t)v;
    return true;
}

static int32_t clamp_i32(int64_t v) {
    if (v > INT32_MAX) return INT32_MAX;
    if (v < INT32_MIN) return INT32_MIN;
    return (int32_t)v;
}

static uint32_t clamp_u32(int64_t v) {
    if (v <= 0) return 0;
    if ((uint64_t)v > UINT32_MAX) return UINT32_MAX;
    return (uint32_t)v;
}

static bool json_skip_value(const char *s, size_t len, size_t *pos, int depth) {
    if (depth > 16) return false;
    json_skip_ws(s, len, pos);
    if (*pos >= len) return false;
    char c = s[*pos];
    if (c == '"') {
        struct bytebuf tmp = {0};
        bool ok = json_parse_string(s, len, pos, &tmp);
        bb_free(&tmp);
        return ok;
    }
    if (c == '{' || c == '[') {
        char close_ch = (c == '{') ? '}' : ']';
        (*pos)++;
        json_skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == close_ch) {
            (*pos)++;
            return true;
        }
        while (*pos < len) {
            if (c == '{') {
                struct bytebuf k = {0};
                bool ok = json_parse_string(s, len, pos, &k);
                bb_free(&k);
                if (!ok) return false;
                json_skip_ws(s, len, pos);
                if (*pos >= len || s[*pos] != ':') return false;
                (*pos)++;
            }
            if (!json_skip_value(s, len, pos, depth + 1)) return false;
            json_skip_ws(s, len, pos);
            if (*pos >= len) return false;
            if (s[*pos] == ',') {
                (*pos)++;
            } else if (s[*pos] == close_ch) {
                (*pos)++;
                return true;
            } else {
                return false;
            }
        }
        return false;
    }
    if (c == 't' && *pos + 4 <= len && memcmp(s + *pos, "true", 4) == 0) {
        *pos += 4;
        return true;
    }
    if (c == 'f' && *pos + 5 <= len && memcmp(s + *pos, "false", 5) == 0) {
        *pos += 5;
        return true;
    }
    if (c == 'n' && *pos + 4 <= len && memcmp(s + *pos, "null", 4) == 0) {
        *pos += 4;
        return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        int64_t dummy = 0;
        return json_parse_int64(s, len, pos, &dummy);
    }
    return false;
}

/* ---- Bridge state ---- */

struct bridge {
    const char *socket_path;
    const char *wayland_display_arg;
    char holes_socket_path[PATH_MAX];
    bool no_wayland;
    bool verbose;
    double surface_scale;

    /* Android Unix socket server */
    int listen_fd;
    int client_fd;
    struct bytebuf client_in;
    struct bytebuf client_out;
    bool client_in_discard;

    /* Wayland client */
    struct wl_display *wl_display;
    struct wl_registry *wl_registry;
    struct wl_seat *wl_seat;
    struct zwp_text_input_manager_v3 *ti_mgr;
    struct zwp_text_input_v3 *ti;
    bool ti_entered;
    bool wl_flush_needed;
    uint32_t commit_serial;

    /* Pending Wayland double-buffered incoming events */
    bool has_pending_preedit;
    char *pending_preedit;
    int32_t pending_cursor_begin;
    int32_t pending_cursor_end;
    bool has_pending_commit;
    char *pending_commit;
    bool has_pending_delete;
    uint32_t pending_delete_before;
    uint32_t pending_delete_after;

    /* Tracks whether Android currently holds a non-empty preedit */
    bool android_has_preedit;

    /* Current Android IME state */
    bool android_enabled;
    char android_package[256];
    int32_t android_input_type;
    int32_t android_ime_options;
    int32_t cursor_x;
    int32_t cursor_y;
    int32_t cursor_w;
    int32_t cursor_h;
    bool has_cursor;

    /* Optional Waycompose .holes IME proxy socket */
    int holes_fd;
    bool holes_unsupported;
    struct bytebuf holes_in;
    struct bytebuf holes_out;
    bool holes_in_discard;
};

static bool set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags < 0 || fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC) < 0) return false;
    return true;
}

static void queue_to_client(struct bridge *b, const char *data, size_t len) {
    if (b->client_fd < 0 || len == 0) return;
    if (len > MAX_OUTBUF_LEN || b->client_out.len > MAX_OUTBUF_LEN - len ||
        !bb_append(&b->client_out, data, len)) {
        if (b->verbose) {
            fprintf(stderr, "wc-android-ime-bridge: client output buffer full, dropping client\n");
        }
        close(b->client_fd);
        b->client_fd = -1;
        b->client_in.len = 0;
        b->client_out.len = 0;
        b->client_in_discard = false;
        return;
    }
}

static void flush_fd_outbuf(int *fd, struct bytebuf *out, struct bytebuf *in, bool verbose, const char *label) {
    while (*fd >= 0 && out->len > 0) {
        ssize_t n = send(*fd, out->data, out->len, 0);
        if (n > 0) {
            bb_consume(out, (size_t)n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            if (verbose) {
                fprintf(stderr, "wc-android-ime-bridge: %s write error: %s\n", label, strerror(errno));
            }
            close(*fd);
            *fd = -1;
            out->len = 0;
            in->len = 0;
            break;
        }
    }
}

static void send_preedit_to_android(struct bridge *b, const char *text, int32_t cbegin, int32_t cend) {
    struct bytebuf msg = {0};
    if (!bb_append_str(&msg, "{\"op\":\"preedit\",\"text\":")) goto fail;
    if (!json_append_quoted(&msg, text ? text : "")) goto fail;
    char tail[96];
    int n = snprintf(tail, sizeof(tail), ",\"cursor_begin\":%d,\"cursor_end\":%d}\n",
                     (int)cbegin, (int)cend);
    if (n < 0 || (size_t)n >= sizeof(tail) || !bb_append(&msg, tail, (size_t)n)) goto fail;
    queue_to_client(b, msg.data, msg.len);
    b->android_has_preedit = (text != NULL && text[0] != '\0');
fail:
    bb_free(&msg);
}

static void send_commit_to_android(struct bridge *b, const char *text) {
    struct bytebuf msg = {0};
    if (!bb_append_str(&msg, "{\"op\":\"commit\",\"text\":")) goto fail;
    if (!json_append_quoted(&msg, text ? text : "")) goto fail;
    if (!bb_append_str(&msg, "}\n")) goto fail;
    queue_to_client(b, msg.data, msg.len);
fail:
    bb_free(&msg);
}

static void send_delete_to_android(struct bridge *b, uint32_t before, uint32_t after) {
    char buf[96];
    int n = snprintf(buf, sizeof(buf),
                     "{\"op\":\"delete_surrounding\",\"before\":%u,\"after\":%u}\n",
                     (unsigned)before, (unsigned)after);
    if (n > 0 && (size_t)n < sizeof(buf)) queue_to_client(b, buf, (size_t)n);
}

static void send_done_to_android(struct bridge *b) {
    static const char done_msg[] = "{\"op\":\"done\"}\n";
    queue_to_client(b, done_msg, sizeof(done_msg) - 1);
}

/* ---- Android InputType -> Wayland zwp_text_input_v3 content type ---- */

static void map_android_input_type(int32_t input_type, uint32_t *out_hint, uint32_t *out_purpose) {
    uint32_t hint = ZWP_TEXT_INPUT_V3_CONTENT_HINT_NONE;
    uint32_t purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NORMAL;

    int32_t cls = input_type & ANDROID_TYPE_MASK_CLASS;
    int32_t var = input_type & ANDROID_TYPE_MASK_VARIATION;
    int32_t flg = input_type & ANDROID_TYPE_MASK_FLAGS;

    if (cls == ANDROID_TYPE_CLASS_NUMBER) {
        if (var == ANDROID_TYPE_NUMBER_VARIATION_PASSWORD) {
            purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_PIN;
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_HIDDEN_TEXT |
                    ZWP_TEXT_INPUT_V3_CONTENT_HINT_SENSITIVE_DATA;
        } else {
            purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NUMBER;
        }
    } else if (cls == ANDROID_TYPE_CLASS_PHONE) {
        purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_PHONE;
    } else if (cls == ANDROID_TYPE_CLASS_DATETIME) {
        if (var == ANDROID_TYPE_DATETIME_VARIATION_DATE) {
            purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_DATE;
        } else if (var == ANDROID_TYPE_DATETIME_VARIATION_TIME) {
            purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_TIME;
        } else {
            purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_DATETIME;
        }
    } else if (cls == ANDROID_TYPE_CLASS_TEXT) {
        switch (var) {
            case ANDROID_TYPE_TEXT_VARIATION_URI:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_URL;
                break;
            case ANDROID_TYPE_TEXT_VARIATION_EMAIL_ADDRESS:
            case ANDROID_TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_EMAIL;
                break;
            case ANDROID_TYPE_TEXT_VARIATION_PERSON_NAME:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NAME;
                break;
            case ANDROID_TYPE_TEXT_VARIATION_PASSWORD:
            case ANDROID_TYPE_TEXT_VARIATION_WEB_PASSWORD:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_PASSWORD;
                hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_HIDDEN_TEXT |
                        ZWP_TEXT_INPUT_V3_CONTENT_HINT_SENSITIVE_DATA;
                break;
            case ANDROID_TYPE_TEXT_VARIATION_VISIBLE_PASSWORD:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_PASSWORD;
                hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_SENSITIVE_DATA;
                break;
            default:
                purpose = ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NORMAL;
                break;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_CAP_CHARACTERS) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_UPPERCASE;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_CAP_WORDS) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_TITLECASE;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_CAP_SENTENCES) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_AUTO_CAPITALIZATION;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_AUTO_CORRECT) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_SPELLCHECK;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_AUTO_COMPLETE) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_COMPLETION;
        }
        if (flg & ANDROID_TYPE_TEXT_FLAG_MULTI_LINE) {
            hint |= ZWP_TEXT_INPUT_V3_CONTENT_HINT_MULTILINE;
        }
    }

    *out_hint = hint;
    *out_purpose = purpose;
}

static int32_t scale_coord(struct bridge *b, int32_t v) {
    if (!isfinite(b->surface_scale) || b->surface_scale <= 0.0 || b->surface_scale == 1.0)
        return v;
    double scaled = (double)v / b->surface_scale;
    if (!isfinite(scaled)) return (scaled < 0.0) ? INT32_MIN : INT32_MAX;
    if (scaled >= (double)INT32_MAX) return INT32_MAX;
    if (scaled <= (double)INT32_MIN) return INT32_MIN;
    return (int32_t)llround(scaled);
}

static void reset_pending_wl_events(struct bridge *b) {
    free(b->pending_preedit);
    b->pending_preedit = NULL;
    b->has_pending_preedit = false;
    b->pending_cursor_begin = 0;
    b->pending_cursor_end = 0;

    free(b->pending_commit);
    b->pending_commit = NULL;
    b->has_pending_commit = false;

    b->has_pending_delete = false;
    b->pending_delete_before = 0;
    b->pending_delete_after = 0;
}

static void wl_apply_enable(struct bridge *b) {
    if (!b->ti) return;
    uint32_t hint = 0, purpose = 0;
    map_android_input_type(b->android_input_type, &hint, &purpose);

    zwp_text_input_v3_enable(b->ti);
    zwp_text_input_v3_set_content_type(b->ti, hint, purpose);
    if (b->has_cursor) {
        int32_t sx = scale_coord(b, b->cursor_x);
        int32_t sy = scale_coord(b, b->cursor_y);
        int32_t sw = scale_coord(b, b->cursor_w);
        int32_t sh = scale_coord(b, b->cursor_h);
        if (sw < 1) sw = 1;
        if (sh < 1) sh = 1;
        zwp_text_input_v3_set_cursor_rectangle(b->ti, sx, sy, sw, sh);
    }
    zwp_text_input_v3_commit(b->ti);
    b->commit_serial++;
    b->wl_flush_needed = true;
}

static void wl_apply_cursor(struct bridge *b) {
    if (!b->ti || !b->android_enabled) return;
    int32_t sx = scale_coord(b, b->cursor_x);
    int32_t sy = scale_coord(b, b->cursor_y);
    int32_t sw = scale_coord(b, b->cursor_w);
    int32_t sh = scale_coord(b, b->cursor_h);
    if (sw < 1) sw = 1;
    if (sh < 1) sh = 1;
    zwp_text_input_v3_set_cursor_rectangle(b->ti, sx, sy, sw, sh);
    zwp_text_input_v3_commit(b->ti);
    b->commit_serial++;
    b->wl_flush_needed = true;
}

static void wl_apply_disable(struct bridge *b) {
    if (!b->ti) return;
    zwp_text_input_v3_disable(b->ti);
    zwp_text_input_v3_commit(b->ti);
    b->commit_serial++;
    b->wl_flush_needed = true;
}

/* ---- Wayland zwp_text_input_v3 callbacks ---- */

static void ti_handle_enter(void *data, struct zwp_text_input_v3 *ti, struct wl_surface *surface) {
    (void)ti;
    (void)surface;
    struct bridge *b = data;
    b->ti_entered = true;
    if (b->verbose) {
        fprintf(stderr, "wc-android-ime-bridge: zwp_text_input_v3.enter\n");
    }
    if (b->android_enabled) {
        wl_apply_enable(b);
    }
}

static void ti_handle_leave(void *data, struct zwp_text_input_v3 *ti, struct wl_surface *surface) {
    (void)ti;
    (void)surface;
    struct bridge *b = data;
    b->ti_entered = false;
    reset_pending_wl_events(b);
    if (b->verbose) {
        fprintf(stderr, "wc-android-ime-bridge: zwp_text_input_v3.leave\n");
    }
    if (b->android_has_preedit) {
        send_preedit_to_android(b, "", 0, 0);
        send_done_to_android(b);
    }
}

static void ti_handle_preedit_string(void *data, struct zwp_text_input_v3 *ti,
                                     const char *text, int32_t cursor_begin, int32_t cursor_end) {
    (void)ti;
    struct bridge *b = data;
    free(b->pending_preedit);
    b->pending_preedit = strdup(text ? text : "");
    b->pending_cursor_begin = cursor_begin;
    b->pending_cursor_end = cursor_end;
    b->has_pending_preedit = true;
}

static void ti_handle_commit_string(void *data, struct zwp_text_input_v3 *ti, const char *text) {
    (void)ti;
    struct bridge *b = data;
    free(b->pending_commit);
    b->pending_commit = strdup(text ? text : "");
    b->has_pending_commit = true;
}

static void ti_handle_delete_surrounding_text(void *data, struct zwp_text_input_v3 *ti,
                                              uint32_t before_length, uint32_t after_length) {
    (void)ti;
    struct bridge *b = data;
    b->pending_delete_before = before_length;
    b->pending_delete_after = after_length;
    b->has_pending_delete = true;
}

static void ti_handle_done(void *data, struct zwp_text_input_v3 *ti, uint32_t serial) {
    (void)ti;
    (void)serial;
    struct bridge *b = data;

    if (b->has_pending_delete) {
        send_delete_to_android(b, b->pending_delete_before, b->pending_delete_after);
    }
    if (b->has_pending_commit) {
        send_commit_to_android(b, b->pending_commit ? b->pending_commit : "");
    }
    if (b->has_pending_preedit) {
        send_preedit_to_android(b, b->pending_preedit ? b->pending_preedit : "",
                                b->pending_cursor_begin, b->pending_cursor_end);
    } else if (b->android_has_preedit) {
        /* Per zwp_text_input_v3 spec, omitted preedit_string resets preedit to empty on done. */
        send_preedit_to_android(b, "", 0, 0);
    }
    send_done_to_android(b);
    reset_pending_wl_events(b);
}

static const struct zwp_text_input_v3_listener ti_listener = {
    .enter = ti_handle_enter,
    .leave = ti_handle_leave,
    .preedit_string = ti_handle_preedit_string,
    .commit_string = ti_handle_commit_string,
    .delete_surrounding_text = ti_handle_delete_surrounding_text,
    .done = ti_handle_done,
};

static void maybe_create_text_input(struct bridge *b) {
    if (b->ti || !b->ti_mgr || !b->wl_seat) return;
    b->ti = zwp_text_input_manager_v3_get_text_input(b->ti_mgr, b->wl_seat);
    if (!b->ti) return;
    zwp_text_input_v3_add_listener(b->ti, &ti_listener, b);
    if (b->verbose) {
        fprintf(stderr, "wc-android-ime-bridge: bound zwp_text_input_v3\n");
    }
    if (b->android_enabled) {
        wl_apply_enable(b);
    }
}

static void registry_global(void *data, struct wl_registry *registry, uint32_t name,
                            const char *interface, uint32_t version) {
    struct bridge *b = data;
    if (strcmp(interface, wl_seat_interface.name) == 0 && !b->wl_seat) {
        uint32_t v = version < 5 ? version : 5;
        b->wl_seat = wl_registry_bind(registry, name, &wl_seat_interface, v);
        maybe_create_text_input(b);
    } else if (strcmp(interface, zwp_text_input_manager_v3_interface.name) == 0 && !b->ti_mgr) {
        b->ti_mgr = wl_registry_bind(registry, name, &zwp_text_input_manager_v3_interface, 1);
        maybe_create_text_input(b);
    }
}

static void registry_global_remove(void *data, struct wl_registry *registry, uint32_t name) {
    (void)data;
    (void)registry;
    (void)name;
}

static const struct wl_registry_listener registry_listener = {
    .global = registry_global,
    .global_remove = registry_global_remove,
};

static void wayland_disconnect(struct bridge *b) {
    reset_pending_wl_events(b);
    if (b->ti) {
        zwp_text_input_v3_destroy(b->ti);
        b->ti = NULL;
    }
    if (b->ti_mgr) {
        zwp_text_input_manager_v3_destroy(b->ti_mgr);
        b->ti_mgr = NULL;
    }
    if (b->wl_seat) {
        wl_seat_destroy(b->wl_seat);
        b->wl_seat = NULL;
    }
    if (b->wl_registry) {
        wl_registry_destroy(b->wl_registry);
        b->wl_registry = NULL;
    }
    if (b->wl_display) {
        wl_display_disconnect(b->wl_display);
        b->wl_display = NULL;
    }
    b->ti_entered = false;
    b->wl_flush_needed = false;
}

static bool wayland_try_connect(struct bridge *b) {
    if (b->no_wayland || b->wl_display) return b->wl_display != NULL;
    b->wl_display = wl_display_connect(b->wayland_display_arg);
    if (!b->wl_display) return false;

    b->wl_registry = wl_display_get_registry(b->wl_display);
    if (!b->wl_registry) {
        wayland_disconnect(b);
        return false;
    }
    wl_registry_add_listener(b->wl_registry, &registry_listener, b);
    if (wl_display_roundtrip(b->wl_display) < 0) {
        wayland_disconnect(b);
        return false;
    }
    if (b->verbose) {
        fprintf(stderr, "wc-android-ime-bridge: connected to Wayland compositor (seat=%s, ti_v3=%s)\n",
                b->wl_seat ? "yes" : "no", b->ti ? "yes" : "no");
    }
    return true;
}

/* ---- Waycompose .holes IME proxy ---- */

static void discover_holes_socket(struct bridge *b) {
    if (b->holes_socket_path[0] != '\0') return;
    const char *env_holes = getenv("WC_HOLES_SOCKET");
    if (env_holes && env_holes[0] != '\0') {
        int n = snprintf(b->holes_socket_path, sizeof(b->holes_socket_path), "%s", env_holes);
        if (n < 0 || (size_t)n >= sizeof(b->holes_socket_path)) {
            b->holes_socket_path[0] = '\0';
        }
        return;
    }
    const char *wd = b->wayland_display_arg ? b->wayland_display_arg : getenv("WAYLAND_DISPLAY");
    if (!wd || wd[0] == '\0') return;
    char candidate[PATH_MAX];
    int n = 0;
    if (wd[0] == '/') {
        n = snprintf(candidate, sizeof(candidate), "%s.holes", wd);
    } else {
        const char *xdg = getenv("XDG_RUNTIME_DIR");
        if (!xdg || xdg[0] == '\0') return;
        n = snprintf(candidate, sizeof(candidate), "%s/%s.holes", xdg, wd);
    }
    if (n < 0 || (size_t)n >= sizeof(candidate)) return;
    struct stat st;
    if (stat(candidate, &st) == 0 && S_ISSOCK(st.st_mode)) {
        snprintf(b->holes_socket_path, sizeof(b->holes_socket_path), "%s", candidate);
    }
}

static bool holes_ensure_connected(struct bridge *b) {
    if (b->holes_unsupported) return false;
    if (b->holes_fd >= 0) return true;
    discover_holes_socket(b);
    if (b->holes_socket_path[0] == '\0') return false;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    if (!set_nonblock_cloexec(fd)) {
        close(fd);
        return false;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(b->holes_socket_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return false;
    }
    strcpy(addr.sun_path, b->holes_socket_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 && errno != EINPROGRESS) {
        close(fd);
        return false;
    }
    b->holes_fd = fd;
    if (b->verbose) {
        fprintf(stderr, "wc-android-ime-bridge: connected to .holes socket %s\n", b->holes_socket_path);
    }
    return true;
}

static void holes_send_line(struct bridge *b, const char *data, size_t len) {
    if (!holes_ensure_connected(b)) return;
    if (len > MAX_OUTBUF_LEN || b->holes_out.len > MAX_OUTBUF_LEN - len) return;
    if (!bb_append(&b->holes_out, data, len)) return;
    flush_fd_outbuf(&b->holes_fd, &b->holes_out, &b->holes_in, b->verbose, ".holes");
}

static void holes_send_enable(struct bridge *b) {
    struct bytebuf msg = {0};
    if (!bb_append_str(&msg, "{\"cmd\":\"ime_enable\",\"package\":")) goto fail;
    if (!json_append_quoted(&msg, b->android_package)) goto fail;
    char tail[192];
    int n = snprintf(tail, sizeof(tail),
                     ",\"input_type\":%d,\"ime_options\":%d,\"x\":%d,\"y\":%d,\"w\":%d,\"h\":%d}\n",
                     (int)b->android_input_type, (int)b->android_ime_options,
                     (int)scale_coord(b, b->cursor_x), (int)scale_coord(b, b->cursor_y),
                     (int)(scale_coord(b, b->cursor_w) > 0 ? scale_coord(b, b->cursor_w) : 1),
                     (int)(scale_coord(b, b->cursor_h) > 0 ? scale_coord(b, b->cursor_h) : 1));
    if (n < 0 || (size_t)n >= sizeof(tail) || !bb_append(&msg, tail, (size_t)n)) goto fail;
    holes_send_line(b, msg.data, msg.len);
fail:
    bb_free(&msg);
}

static void holes_send_cursor(struct bridge *b) {
    char buf[160];
    int sw = scale_coord(b, b->cursor_w);
    int sh = scale_coord(b, b->cursor_h);
    if (sw < 1) sw = 1;
    if (sh < 1) sh = 1;
    int n = snprintf(buf, sizeof(buf),
                     "{\"cmd\":\"ime_cursor\",\"x\":%d,\"y\":%d,\"w\":%d,\"h\":%d}\n",
                     (int)scale_coord(b, b->cursor_x), (int)scale_coord(b, b->cursor_y),
                     (int)sw, (int)sh);
    if (n > 0 && (size_t)n < sizeof(buf)) holes_send_line(b, buf, (size_t)n);
}

static void holes_send_disable(struct bridge *b) {
    static const char msg[] = "{\"cmd\":\"ime_disable\"}\n";
    holes_send_line(b, msg, sizeof(msg) - 1);
}

static void handle_holes_line(struct bridge *b, const char *line, size_t len) {
    size_t pos = 0;
    json_skip_ws(line, len, &pos);
    if (pos >= len || line[pos] != '{') return;
    pos++;

    struct bytebuf key = {0}, val_str = {0}, op = {0}, text = {0}, err = {0};
    bool has_ok = false, ok_val = true;
    int64_t cbegin = 0, cend = 0, before = 0, after = 0;

    json_skip_ws(line, len, &pos);
    if (pos < len && line[pos] != '}') {
        while (pos < len) {
            if (!json_parse_string(line, len, &pos, &key)) goto done;
            json_skip_ws(line, len, &pos);
            if (pos >= len || line[pos] != ':') goto done;
            pos++;
            json_skip_ws(line, len, &pos);

            if (strcmp(key.data, "op") == 0) {
                if (!json_parse_string(line, len, &pos, &op)) goto done;
            } else if (strcmp(key.data, "text") == 0) {
                if (!json_parse_string(line, len, &pos, &text)) goto done;
            } else if (strcmp(key.data, "error") == 0) {
                if (!json_parse_string(line, len, &pos, &err)) goto done;
            } else if (strcmp(key.data, "cursor_begin") == 0) {
                if (!json_parse_int64(line, len, &pos, &cbegin)) goto done;
            } else if (strcmp(key.data, "cursor_end") == 0) {
                if (!json_parse_int64(line, len, &pos, &cend)) goto done;
            } else if (strcmp(key.data, "before") == 0) {
                if (!json_parse_int64(line, len, &pos, &before)) goto done;
            } else if (strcmp(key.data, "after") == 0) {
                if (!json_parse_int64(line, len, &pos, &after)) goto done;
            } else if (strcmp(key.data, "ok") == 0) {
                if (pos + 4 <= len && memcmp(line + pos, "true", 4) == 0) {
                    has_ok = true;
                    ok_val = true;
                    pos += 4;
                } else if (pos + 5 <= len && memcmp(line + pos, "false", 5) == 0) {
                    has_ok = true;
                    ok_val = false;
                    pos += 5;
                } else {
                    goto done;
                }
            } else {
                if (!json_skip_value(line, len, &pos, 0)) goto done;
            }

            json_skip_ws(line, len, &pos);
            if (pos >= len) goto done;
            if (line[pos] == ',') {
                pos++;
            } else if (line[pos] == '}') {
                pos++;
                break;
            } else {
                goto done;
            }
        }
    }

    if (has_ok && !ok_val && err.data && strstr(err.data, "unknown holes cmd") != NULL) {
        if (b->verbose) {
            fprintf(stderr, "wc-android-ime-bridge: .holes compositor has no IME proxy cmd; using zwp_text_input_v3\n");
        }
        b->holes_unsupported = true;
        if (b->holes_fd >= 0) {
            close(b->holes_fd);
            b->holes_fd = -1;
        }
        b->holes_out.len = 0;
        b->holes_in.len = 0;
        goto done;
    }

    if (op.len > 0) {
        if (strcmp(op.data, "preedit") == 0) {
            send_preedit_to_android(b, text.data ? text.data : "", clamp_i32(cbegin), clamp_i32(cend));
        } else if (strcmp(op.data, "commit") == 0) {
            send_commit_to_android(b, text.data ? text.data : "");
        } else if (strcmp(op.data, "delete_surrounding") == 0) {
            send_delete_to_android(b, clamp_u32(before), clamp_u32(after));
        } else if (strcmp(op.data, "done") == 0) {
            send_done_to_android(b);
        }
    }

done:
    bb_free(&key);
    bb_free(&val_str);
    bb_free(&op);
    bb_free(&text);
    bb_free(&err);
}

/* ---- Android -> Bridge JSON message handling ---- */

static void handle_android_line(struct bridge *b, const char *line, size_t len) {
    size_t pos = 0;
    json_skip_ws(line, len, &pos);
    if (pos >= len || line[pos] != '{') return;
    pos++;

    struct bytebuf key = {0}, op = {0}, pkg = {0};
    int64_t input_type = 0, ime_options = 0;
    int64_t x = 0, y = 0, w = 1, h = 24;
    bool has_rect = false;

    json_skip_ws(line, len, &pos);
    if (pos < len && line[pos] != '}') {
        while (pos < len) {
            if (!json_parse_string(line, len, &pos, &key)) goto done;
            json_skip_ws(line, len, &pos);
            if (pos >= len || line[pos] != ':') goto done;
            pos++;
            json_skip_ws(line, len, &pos);

            if (strcmp(key.data, "op") == 0) {
                if (!json_parse_string(line, len, &pos, &op)) goto done;
            } else if (strcmp(key.data, "package") == 0) {
                if (!json_parse_string(line, len, &pos, &pkg)) goto done;
            } else if (strcmp(key.data, "input_type") == 0) {
                if (!json_parse_int64(line, len, &pos, &input_type)) goto done;
            } else if (strcmp(key.data, "ime_options") == 0) {
                if (!json_parse_int64(line, len, &pos, &ime_options)) goto done;
            } else if (strcmp(key.data, "x") == 0) {
                if (!json_parse_int64(line, len, &pos, &x)) goto done;
                has_rect = true;
            } else if (strcmp(key.data, "y") == 0) {
                if (!json_parse_int64(line, len, &pos, &y)) goto done;
                has_rect = true;
            } else if (strcmp(key.data, "w") == 0) {
                if (!json_parse_int64(line, len, &pos, &w)) goto done;
                has_rect = true;
            } else if (strcmp(key.data, "h") == 0) {
                if (!json_parse_int64(line, len, &pos, &h)) goto done;
                has_rect = true;
            } else {
                if (!json_skip_value(line, len, &pos, 0)) goto done;
            }

            json_skip_ws(line, len, &pos);
            if (pos >= len) goto done;
            if (line[pos] == ',') {
                pos++;
            } else if (line[pos] == '}') {
                pos++;
                break;
            } else {
                goto done;
            }
        }
    }

    if (op.len == 0) goto done;

    if (strcmp(op.data, "enable") == 0) {
        b->android_enabled = true;
        snprintf(b->android_package, sizeof(b->android_package), "%s", pkg.data ? pkg.data : "");
        b->android_input_type = clamp_i32(input_type);
        b->android_ime_options = clamp_i32(ime_options);
        if (has_rect) {
            b->cursor_x = clamp_i32(x);
            b->cursor_y = clamp_i32(y);
            int32_t cw = clamp_i32(w);
            int32_t ch = clamp_i32(h);
            b->cursor_w = (cw > 0) ? cw : 1;
            b->cursor_h = (ch > 0) ? ch : 1;
            b->has_cursor = true;
        }
        if (b->verbose) {
            fprintf(stderr, "wc-android-ime-bridge: android enable pkg=%s input_type=0x%x rect=(%d,%d,%d,%d)\n",
                    b->android_package, (unsigned)b->android_input_type,
                    (int)b->cursor_x, (int)b->cursor_y, (int)b->cursor_w, (int)b->cursor_h);
        }
        wl_apply_enable(b);
        holes_send_enable(b);
    } else if (strcmp(op.data, "cursor") == 0) {
        b->cursor_x = clamp_i32(x);
        b->cursor_y = clamp_i32(y);
        int32_t cw = clamp_i32(w);
        int32_t ch = clamp_i32(h);
        b->cursor_w = (cw > 0) ? cw : 1;
        b->cursor_h = (ch > 0) ? ch : 1;
        b->has_cursor = true;
        if (b->verbose) {
            fprintf(stderr, "wc-android-ime-bridge: android cursor rect=(%d,%d,%d,%d)\n",
                    (int)b->cursor_x, (int)b->cursor_y, (int)b->cursor_w, (int)b->cursor_h);
        }
        wl_apply_cursor(b);
        if (b->android_enabled) {
            holes_send_cursor(b);
        }
    } else if (strcmp(op.data, "disable") == 0) {
        bool was_enabled = b->android_enabled;
        b->android_enabled = false;
        b->android_has_preedit = false;
        if (b->verbose) {
            fprintf(stderr, "wc-android-ime-bridge: android disable\n");
        }
        if (was_enabled) {
            wl_apply_disable(b);
            holes_send_disable(b);
        }
    }

done:
    bb_free(&key);
    bb_free(&op);
    bb_free(&pkg);
}

static void drain_lines(struct bridge *b, int *fd, struct bytebuf *in,
                        struct bytebuf *out, bool *discard_until_nl,
                        void (*handler)(struct bridge *, const char *, size_t),
                        const char *label) {
    char tmp[4096];
    for (;;) {
        ssize_t n = recv(*fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            const char *cur = tmp;
            size_t rem = (size_t)n;
            while (rem > 0) {
                if (*discard_until_nl) {
                    const char *nl = memchr(cur, '\n', rem);
                    if (!nl) {
                        rem = 0;
                        break;
                    }
                    size_t skip = (size_t)(nl - cur) + 1;
                    cur += skip;
                    rem -= skip;
                    *discard_until_nl = false;
                    continue;
                }
                const char *nl = memchr(cur, '\n', rem);
                size_t seg = nl ? (size_t)(nl - cur) : rem;
                if (seg > MAX_LINE_LEN || in->len > MAX_LINE_LEN - seg) {
                    /* Oversized line: drop accumulated prefix and discard
                     * remaining bytes through its terminating newline. */
                    in->len = 0;
                    if (in->data) in->data[0] = '\0';
                    if (nl) {
                        size_t skip = seg + 1;
                        cur += skip;
                        rem -= skip;
                    } else {
                        *discard_until_nl = true;
                        rem = 0;
                    }
                    continue;
                }
                if (seg > 0 && !bb_append(in, cur, seg)) {
                    in->len = 0;
                    if (in->data) in->data[0] = '\0';
                    *discard_until_nl = (nl == NULL);
                    if (nl) {
                        cur += seg + 1;
                        rem -= seg + 1;
                    } else {
                        rem = 0;
                    }
                    continue;
                }
                if (!nl) {
                    rem = 0;
                    break;
                }
                cur += seg + 1;
                rem -= seg + 1;
                size_t line_len = in->len;
                char *line_copy = line_len > 0 ? malloc(line_len + 1) : NULL;
                if (line_copy) {
                    memcpy(line_copy, in->data, line_len);
                    line_copy[line_len] = '\0';
                }
                in->len = 0;
                if (in->data) in->data[0] = '\0';
                if (line_copy) {
                    handler(b, line_copy, line_len);
                    free(line_copy);
                }
                if (*fd < 0) return;
            }
        } else if (n == 0) {
            if (b->verbose) {
                fprintf(stderr, "wc-android-ime-bridge: %s disconnected\n", label);
            }
            close(*fd);
            *fd = -1;
            in->len = 0;
            if (out) out->len = 0;
            *discard_until_nl = false;
            return;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        } else {
            if (b->verbose) {
                fprintf(stderr, "wc-android-ime-bridge: %s read error: %s\n", label, strerror(errno));
            }
            close(*fd);
            *fd = -1;
            in->len = 0;
            if (out) out->len = 0;
            *discard_until_nl = false;
            return;
        }
    }
}

static int setup_listen_socket(const char *path) {
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "wc-android-ime-bridge: socket path too long: %s\n", path);
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    if (!set_nonblock_cloexec(fd)) {
        perror("fcntl");
        close(fd);
        return -1;
    }

    unlink(path);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "wc-android-ime-bridge: bind(%s): %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    /* Allow Android app UID (u0_a*) inside the container to connect. */
    (void)chmod(path, 0666);

    if (listen(fd, 4) < 0) {
        perror("listen");
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --socket <path>           Unix socket path (default: %s)\n"
            "  --wayland-display <name>  Wayland display name or socket path\n"
            "  --holes-socket <path>     Waycompose .holes IME proxy socket path\n"
            "  --scale <float>           Divide Android cursor coordinates by scale (default: 1.0)\n"
            "  --no-wayland              Disable Wayland connection (holes/IPC mode)\n"
            "  -v, --verbose             Log protocol events to stderr\n"
            "  -h, --help                Show this help\n",
            prog, DEFAULT_SOCKET_PATH);
}

int main(int argc, char **argv) {
    struct bridge b;
    memset(&b, 0, sizeof(b));
    b.socket_path = getenv("WC_ANDROID_IME_SOCKET");
    if (!b.socket_path || b.socket_path[0] == '\0') {
        b.socket_path = DEFAULT_SOCKET_PATH;
    }
    b.listen_fd = -1;
    b.client_fd = -1;
    b.holes_fd = -1;
    b.surface_scale = 1.0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            b.socket_path = argv[++i];
        } else if (strcmp(argv[i], "--wayland-display") == 0 && i + 1 < argc) {
            b.wayland_display_arg = argv[++i];
        } else if (strcmp(argv[i], "--holes-socket") == 0 && i + 1 < argc) {
            int hn = snprintf(b.holes_socket_path, sizeof(b.holes_socket_path), "%s", argv[++i]);
            if (hn < 0 || (size_t)hn >= sizeof(b.holes_socket_path)) {
                fprintf(stderr, "wc-android-ime-bridge: --holes-socket path too long\n");
                return 2;
            }
        } else if ((strcmp(argv[i], "--scale") == 0 || strcmp(argv[i], "--surface-scale") == 0) &&
                   i + 1 < argc) {
            const char *sarg = argv[++i];
            char *sendp = NULL;
            b.surface_scale = strtod(sarg, &sendp);
            if (sendp == sarg || *sendp != '\0' || !isfinite(b.surface_scale) || !(b.surface_scale > 0.0))
                b.surface_scale = 1.0;
        } else if (strcmp(argv[i], "--no-wayland") == 0) {
            b.no_wayland = true;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            b.verbose = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "wc-android-ime-bridge: unknown argument: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    b.listen_fd = setup_listen_socket(b.socket_path);
    if (b.listen_fd < 0) return 1;

    wayland_try_connect(&b);

    if (b.verbose) {
        fprintf(stderr, "wc-android-ime-bridge: listening on %s\n", b.socket_path);
    }

    while (!g_stop) {
        if (!b.no_wayland && !b.wl_display) {
            wayland_try_connect(&b);
        }

        bool wl_prepared = false;
        int wl_fd = -1;
        short wl_events = POLLIN;

        if (b.wl_display) {
            while (wl_display_prepare_read(b.wl_display) != 0) {
                if (wl_display_dispatch_pending(b.wl_display) < 0) {
                    wayland_disconnect(&b);
                    break;
                }
            }
            if (b.wl_display) {
                wl_prepared = true;
                wl_fd = wl_display_get_fd(b.wl_display);
                if (wl_display_flush(b.wl_display) < 0) {
                    if (errno == EAGAIN) {
                        wl_events |= POLLOUT;
                    } else {
                        wl_display_cancel_read(b.wl_display);
                        wl_prepared = false;
                        wayland_disconnect(&b);
                    }
                } else {
                    b.wl_flush_needed = false;
                }
            }
        }

        struct pollfd fds[4];
        nfds_t nfds = 0;
        int idx_listen = -1, idx_client = -1, idx_wl = -1, idx_holes = -1;

        idx_listen = (int)nfds;
        fds[nfds].fd = b.listen_fd;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;

        if (b.client_fd >= 0) {
            idx_client = (int)nfds;
            fds[nfds].fd = b.client_fd;
            fds[nfds].events = POLLIN | (b.client_out.len > 0 ? POLLOUT : 0);
            fds[nfds].revents = 0;
            nfds++;
        }

        if (b.wl_display && wl_fd >= 0) {
            idx_wl = (int)nfds;
            fds[nfds].fd = wl_fd;
            fds[nfds].events = wl_events;
            fds[nfds].revents = 0;
            nfds++;
        }

        if (b.holes_fd >= 0) {
            idx_holes = (int)nfds;
            fds[nfds].fd = b.holes_fd;
            fds[nfds].events = POLLIN | (b.holes_out.len > 0 ? POLLOUT : 0);
            fds[nfds].revents = 0;
            nfds++;
        }

        /* Sleep completely idle (-1) whenever Wayland is connected or disabled. */
        int timeout_ms = (!b.no_wayland && !b.wl_display) ? 1000 : -1;
        int rc = poll(fds, nfds, timeout_ms);
        if (rc < 0) {
            if (wl_prepared && b.wl_display) {
                wl_display_cancel_read(b.wl_display);
            }
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        /* Handle Wayland read/cancel first per libwayland threading/poll contract. */
        if (wl_prepared && b.wl_display) {
            short re = (idx_wl >= 0) ? fds[idx_wl].revents : 0;
            if (re & POLLIN) {
                if (wl_display_read_events(b.wl_display) < 0 ||
                    wl_display_dispatch_pending(b.wl_display) < 0) {
                    wayland_disconnect(&b);
                }
            } else {
                wl_display_cancel_read(b.wl_display);
                if (re & (POLLERR | POLLHUP | POLLNVAL)) {
                    wayland_disconnect(&b);
                } else if (re & POLLOUT) {
                    if (wl_display_flush(b.wl_display) < 0 && errno != EAGAIN) {
                        wayland_disconnect(&b);
                    }
                }
            }
        }

        /* Accept new Android IME connection. */
        if (idx_listen >= 0 && (fds[idx_listen].revents & POLLIN)) {
            for (;;) {
                int cfd = accept(b.listen_fd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (!set_nonblock_cloexec(cfd)) {
                    close(cfd);
                    continue;
                }
                if (b.client_fd >= 0) {
                    close(b.client_fd);
                }
                b.client_fd = cfd;
                b.client_in.len = 0;
                b.client_out.len = 0;
                b.client_in_discard = false;
                b.android_has_preedit = false;
                if (b.verbose) {
                    fprintf(stderr, "wc-android-ime-bridge: accepted Android IME client\n");
                }
            }
        }

        /* Service Android client socket. */
        if (idx_client >= 0 && b.client_fd >= 0) {
            short re = fds[idx_client].revents;
            if (re & POLLIN) {
                drain_lines(&b, &b.client_fd, &b.client_in, &b.client_out,
                            &b.client_in_discard, handle_android_line, "android-ime");
                if (b.client_fd < 0 && b.android_enabled) {
                    b.android_enabled = false;
                    b.android_has_preedit = false;
                    wl_apply_disable(&b);
                    holes_send_disable(&b);
                }
            }
            if (b.client_fd >= 0 && (re & POLLOUT)) {
                flush_fd_outbuf(&b.client_fd, &b.client_out, &b.client_in, b.verbose, "android-ime");
            } else if (b.client_fd >= 0 && (re & (POLLERR | POLLHUP | POLLNVAL))) {
                close(b.client_fd);
                b.client_fd = -1;
                b.client_in.len = 0;
                b.client_out.len = 0;
                b.client_in_discard = false;
                if (b.android_enabled) {
                    b.android_enabled = false;
                    b.android_has_preedit = false;
                    wl_apply_disable(&b);
                    holes_send_disable(&b);
                }
            }
        }

        /* Service optional Waycompose .holes IME proxy socket. */
        if (idx_holes >= 0 && b.holes_fd >= 0) {
            short re = fds[idx_holes].revents;
            if (re & POLLIN) {
                drain_lines(&b, &b.holes_fd, &b.holes_in, &b.holes_out,
                            &b.holes_in_discard, handle_holes_line, ".holes");
            }
            if (b.holes_fd >= 0 && (re & POLLOUT)) {
                flush_fd_outbuf(&b.holes_fd, &b.holes_out, &b.holes_in, b.verbose, ".holes");
            } else if (b.holes_fd >= 0 && (re & (POLLERR | POLLHUP | POLLNVAL))) {
                close(b.holes_fd);
                b.holes_fd = -1;
                b.holes_in.len = 0;
                b.holes_out.len = 0;
                b.holes_in_discard = false;
            }
        }

        /* Eagerly flush any newly queued output to Android client. */
        if (b.client_fd >= 0 && b.client_out.len > 0) {
            flush_fd_outbuf(&b.client_fd, &b.client_out, &b.client_in, b.verbose, "android-ime");
        }
    }

    wayland_disconnect(&b);
    if (b.holes_fd >= 0) close(b.holes_fd);
    if (b.client_fd >= 0) close(b.client_fd);
    if (b.listen_fd >= 0) close(b.listen_fd);
    unlink(b.socket_path);
    bb_free(&b.client_in);
    bb_free(&b.client_out);
    bb_free(&b.holes_in);
    bb_free(&b.holes_out);
    return 0;
}
