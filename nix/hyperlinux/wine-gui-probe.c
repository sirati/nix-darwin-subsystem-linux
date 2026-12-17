/*
 * Win32 GDI GUI probe for verifying real 32-bit i386 (WoW64) and
 * 64-bit x86_64 (ARM64EC) Windows PE execution under ARM64 Wine + FEX.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#define PROBE_ARCH      "x86_64"
#define PROBE_BANNER    "Hyper Linux Wine ARM64EC x86_64 OK"
#define PROBE_TITLE     "Hyper Linux Wine ARM64EC x86_64 Probe"
#define PROBE_BG_RGB    RGB(20, 34, 38)
#define PROBE_ACCENT    RGB(36, 170, 120)
_Static_assert(sizeof(void *) == 8, "x86_64 build must have 64-bit pointers");
#elif defined(__i386__) || defined(_M_IX86)
#define PROBE_ARCH      "i386"
#define PROBE_BANNER    "Hyper Linux Wine WoW64 i386 OK"
#define PROBE_TITLE     "Hyper Linux Wine WoW64 i386 Probe"
#define PROBE_BG_RGB    RGB(22, 28, 42)
#define PROBE_ACCENT    RGB(45, 125, 225)
_Static_assert(sizeof(void *) == 4, "i386 build must have 32-bit pointers");
#else
#error "Unsupported target architecture: expected i386 or x86_64"
#endif

#define PROBE_WIDTH     640
#define PROBE_HEIGHT    420
#define AUTO_EXIT_TIMER 1

static int g_clicks = 0;
static int g_last_x = -1;
static int g_last_y = -1;
static int g_keys = 0;
static char g_last_key[32] = "none";
static int g_painted = 0;
static HFONT g_font_title = NULL;
static HFONT g_font_body = NULL;
static HFONT g_font_small = NULL;

static void draw_filled_rect(HDC hdc, int l, int t, int r, int b, COLORREF color) {
    RECT rc = { l, t, r, b };
    HBRUSH br = CreateSolidBrush(color);
    FillRect(hdc, &rc, br);
    DeleteObject(br);
}

static void draw_framed_block(HDC hdc, int x, int y, int w, int h, COLORREF fill, const char *label) {
    draw_filled_rect(hdc, x, y, x + w, y + h, fill);
    RECT border = { x, y, x + w, y + h };
    HBRUSH frame = CreateSolidBrush(RGB(235, 240, 248));
    FrameRect(hdc, &border, frame);
    DeleteObject(frame);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(255, 255, 255));
    SelectObject(hdc, g_font_small);
    DrawTextA(hdc, label, -1, &border, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static LRESULT CALLBACK probe_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_LBUTTONDOWN:
    case WM_RBUTTONDOWN: {
        g_clicks++;
        g_last_x = (int)(short)LOWORD(lp);
        g_last_y = (int)(short)HIWORD(lp);
        printf("HL_WINE_PROBE_CLICK arch=%s count=%d x=%d y=%d\n",
               PROBE_ARCH, g_clicks, g_last_x, g_last_y);
        fflush(stdout);
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }
    case WM_KEYDOWN: {
        unsigned int vk = (unsigned int)wp;
        g_keys++;
        if (vk >= 0x20 && vk <= 0x7E) {
            snprintf(g_last_key, sizeof(g_last_key), "'%c' (0x%02X)", (char)vk, vk);
        } else {
            snprintf(g_last_key, sizeof(g_last_key), "VK_0x%02X", vk);
        }
        printf("HL_WINE_PROBE_KEY arch=%s count=%d vk=0x%02X key=%s\n",
               PROBE_ARCH, g_keys, vk, g_last_key);
        fflush(stdout);
        if (vk == VK_ESCAPE) {
            PostQuitMessage(0);
            return 0;
        }
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }
    case WM_TIMER: {
        if (wp == AUTO_EXIT_TIMER) {
            KillTimer(hwnd, AUTO_EXIT_TIMER);
            PostQuitMessage(0);
            return 0;
        }
        break;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);

        /* Background */
        draw_filled_rect(hdc, rc.left, rc.top, rc.right, rc.bottom, PROBE_BG_RGB);

        /* Header bar */
        draw_filled_rect(hdc, 0, 0, rc.right, 76, PROBE_ACCENT);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 255, 255));
        SelectObject(hdc, g_font_title);
        RECT title_rc = { 20, 14, rc.right - 20, 62 };
        DrawTextA(hdc, PROBE_BANNER, -1, &title_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        /* Status card */
        draw_filled_rect(hdc, 24, 96, rc.right - 24, 236, RGB(34, 44, 62));
        RECT card_rc = { 24, 96, rc.right - 24, 236 };
        HBRUSH card_border = CreateSolidBrush(RGB(92, 118, 154));
        FrameRect(hdc, &card_rc, card_border);
        DeleteObject(card_border);

        char info[512];
        snprintf(info, sizeof(info),
                 "Architecture: %s (%u-bit PE, PID %lu)\n"
                 "Mouse clicks: %d   (last: %d, %d)\n"
                 "Key presses:  %d   (last: %s)\n"
                 "Click anywhere or type keys; press ESC to close.",
                 PROBE_ARCH,
                 (unsigned)(sizeof(void *) * 8),
                 (unsigned long)GetCurrentProcessId(),
                 g_clicks, g_last_x, g_last_y,
                 g_keys, g_last_key);

        SetTextColor(hdc, RGB(232, 240, 250));
        SelectObject(hdc, g_font_body);
        RECT text_rc = { 40, 110, rc.right - 40, 224 };
        DrawTextA(hdc, info, -1, &text_rc, DT_LEFT | DT_TOP | DT_WORDBREAK);

        /* Four distinct colored verification blocks */
        int bw = 132, bh = 96, gap = 16, start_x = 28, start_y = 264;
        draw_framed_block(hdc, start_x + (bw + gap) * 0, start_y, bw, bh, RGB(220, 62, 62),  "RED");
        draw_framed_block(hdc, start_x + (bw + gap) * 1, start_y, bw, bh, RGB(46, 178, 92),  "GREEN");
        draw_framed_block(hdc, start_x + (bw + gap) * 2, start_y, bw, bh, RGB(52, 128, 232), "BLUE");
        draw_framed_block(hdc, start_x + (bw + gap) * 3, start_y, bw, bh, RGB(230, 158, 32), "AMBER");

        /* Footer */
        SetTextColor(hdc, RGB(165, 185, 210));
        SelectObject(hdc, g_font_small);
        RECT foot_rc = { 24, 380, rc.right - 24, 408 };
        DrawTextA(hdc, "Win32 GDI Window 640x420 - Hyper Linux Wine + FEX Verification",
                  -1, &foot_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        /* Draw marker at last click position */
        if (g_last_x >= 0 && g_last_y >= 0) {
            HPEN pen = CreatePen(PS_SOLID, 2, RGB(255, 255, 96));
            HBRUSH null_br = (HBRUSH)GetStockObject(NULL_BRUSH);
            HPEN old_pen = (HPEN)SelectObject(hdc, pen);
            HBRUSH old_br = (HBRUSH)SelectObject(hdc, null_br);
            Ellipse(hdc, g_last_x - 10, g_last_y - 10, g_last_x + 10, g_last_y + 10);
            SelectObject(hdc, old_pen);
            SelectObject(hdc, old_br);
            DeleteObject(pen);
        }

        EndPaint(hwnd, &ps);

        if (!g_painted) {
            g_painted = 1;
            printf("HL_WINE_PROBE_PAINTED arch=%s banner=\"%s\"\n", PROBE_ARCH, PROBE_BANNER);
            fflush(stdout);
        }
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int main(int argc, char **argv) {
    int auto_exit_ms = 0;
    const char *env_ms = getenv("HL_PROBE_AUTO_EXIT_MS");
    if (env_ms && env_ms[0] != '\0') {
        auto_exit_ms = atoi(env_ms);
    }
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--auto-exit-ms") == 0 && i + 1 < argc) {
            auto_exit_ms = atoi(argv[++i]);
        }
    }

    printf("HL_WINE_PROBE_START arch=%s ptr_bits=%u pid=%lu banner=\"%s\"\n",
           PROBE_ARCH,
           (unsigned)(sizeof(void *) * 8),
           (unsigned long)GetCurrentProcessId(),
           PROBE_BANNER);
    fflush(stdout);

    HINSTANCE hinst = GetModuleHandleA(NULL);
    g_font_title = CreateFontA(28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "DejaVu Sans");
    g_font_body  = CreateFontA(20, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "DejaVu Sans");
    g_font_small = CreateFontA(16, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "DejaVu Sans");

    WNDCLASSA wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.style         = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc   = probe_wndproc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = "HyperLinuxWineGuiProbe";

    if (!RegisterClassA(&wc)) {
        fprintf(stderr, "HL_WINE_PROBE_ERROR RegisterClassA failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    DWORD style = WS_OVERLAPPEDWINDOW;
    RECT wr = { 0, 0, PROBE_WIDTH, PROBE_HEIGHT };
    AdjustWindowRect(&wr, style, FALSE);

    HWND hwnd = CreateWindowExA(
        0,
        wc.lpszClassName,
        PROBE_TITLE,
        style,
        CW_USEDEFAULT, CW_USEDEFAULT,
        wr.right - wr.left, wr.bottom - wr.top,
        NULL, NULL, hinst, NULL);

    if (!hwnd) {
        fprintf(stderr, "HL_WINE_PROBE_ERROR CreateWindowExA failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    if (auto_exit_ms > 0) {
        SetTimer(hwnd, AUTO_EXIT_TIMER, (UINT)auto_exit_ms, NULL);
    }

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    printf("HL_WINE_PROBE_EXIT arch=%s clicks=%d keys=%d\n", PROBE_ARCH, g_clicks, g_keys);
    fflush(stdout);

    if (g_font_title) DeleteObject(g_font_title);
    if (g_font_body) DeleteObject(g_font_body);
    if (g_font_small) DeleteObject(g_font_small);
    return 0;
}
