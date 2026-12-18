#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <wlanapi.h>
#include <winhttp.h>
#include <commdlg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "diagnosis.h"
#include <stdarg.h>
static const char *labels[] = {"Wi-Fi adapter", "Signal quality", "IPv4 address", "Router replies",
                               "DNS lookup",    "Sign-in check",  "Secure web"};
static const char *status[] = {"N/A", "OK", "CHECK", "FAILED"};
static HWND app, run, save;
static Scan shown, working;
static int phase = -1, done;
#define STEP (WM_APP + 1)
#define READY (WM_APP + 2)
static void result(Scan *s, int i, int state, const char *fmt, ...) {
    Row *r = &s->rows[i];
    r->state = state;
    va_list args;
    va_start(args, fmt);
    vsnprintf(r->detail, sizeof r->detail, fmt, args);
    va_end(args);
    SendMessage(app, STEP, i, 0);
}
static int quality(const GUID *id) {
    HANDLE h;
    DWORD ver, size;
    int q = -1;
    PVOID data = NULL;
    if (WlanOpenHandle(2, NULL, &ver, &h) == 0) {
        if (!WlanQueryInterface(h, id, wlan_intf_opcode_current_connection, NULL, &size, &data,
                                NULL)) {
            q = ((WLAN_CONNECTION_ATTRIBUTES *)data)->wlanAssociationAttributes.wlanSignalQuality;
            WlanFreeMemory(data);
        }
        WlanCloseHandle(h, NULL);
    }
    return q;
}
static void pingRouter(Scan *s, ULONG src, ULONG gw) {
    HANDLE h = IcmpCreateFile();
    if (!gw || !src || h == INVALID_HANDLE_VALUE) {
        if (h != INVALID_HANDLE_VALUE)
            IcmpCloseHandle(h);
        result(s, ROUTER, SKIP, "No IPv4 gateway or ping unavailable");
        return;
    }
    int hits = 0;
    unsigned total = 0;
    for (int i = 0; i < 4; i++) {
        ICMP_ECHO_REPLY buf[6] = {0};
        if (IcmpSendEcho2Ex(h, NULL, NULL, NULL, src, gw, "AirCheck", 8, NULL, buf, sizeof buf,
                            900) &&
            buf[0].Status == IP_SUCCESS) {
            hits++;
            total += buf[0].RoundTripTime;
        }
        Sleep(150);
    }
    IcmpCloseHandle(h);
    if (hits)
        result(s, ROUTER, hits == 4 ? PASS : WARN, "%d/4 replies   /   %.1f ms average", hits,
               (double)total / hits);
    else
        result(s, ROUTER, WARN, "0/4 replies   /   Ping may be blocked");
}
static void local(Scan *s) {
    ULONG len = 16000, err = ERROR_BUFFER_OVERFLOW;
    IP_ADAPTER_ADDRESSES *list = NULL, *a = NULL;
    for (int n = 0; n < 3 && err == ERROR_BUFFER_OVERFLOW; n++) {
        free(list);
        list = malloc(len);
        if (!list) {
            err = ERROR_OUTOFMEMORY;
            break;
        }
        err = GetAdaptersAddresses(AF_UNSPEC,
                                   GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_ALL_INTERFACES,
                                   NULL, list, &len);
    }
    DWORD route = 0;
    GetBestInterface(inet_addr("1.1.1.1"), &route);
    if (!err)
        for (IP_ADAPTER_ADDRESSES *p = list; p; p = p->Next) {
            if (p->IfType != IF_TYPE_IEEE80211)
                continue;
            if (!a || p->OperStatus == IfOperStatusUp)
                a = p;
            if (a->OperStatus == IfOperStatusUp && a->IfIndex == route)
                break;
        }
    if (!a || a->OperStatus != IfOperStatusUp) {
        result(s, WIFI, FAIL,
               err ? "Adapter query failed"
               : a ? "Disconnected or disabled"
                   : "No wireless adapter detected");
        free(list);
        return;
    }
    s->alternate = route && route != a->IfIndex;
    result(s, WIFI, PASS, s->alternate ? "Connected   /   Other IPv4 route active" : "Connected");
    GUID id;
    int q = ConvertInterfaceLuidToGuid(&a->Luid, &id) ? -1 : quality(&id);
    if (q < 0)
        result(s, SIGNAL, SKIP, "Unavailable   /   Windows privacy or driver");
    else
        result(s, SIGNAL, q < 50 ? WARN : PASS, "%d%%   /   %s", q,
               q < 50   ? "Weak"
               : q < 75 ? "Fair"
                        : "Strong");
    ULONG src = 0, gw = 0;
    int apipa = 0;
    for (IP_ADAPTER_UNICAST_ADDRESS *p = a->FirstUnicastAddress; p; p = p->Next) {
        if (p->Address.lpSockaddr->sa_family != AF_INET || p->DadState != IpDadStatePreferred)
            continue;
        ULONG ip = ((SOCKADDR_IN *)p->Address.lpSockaddr)->sin_addr.s_addr;
        if ((ntohl(ip) >> 16) == 0xa9fe) {
            apipa = 1;
            continue;
        }
        src = ip;
        break;
    }
    for (IP_ADAPTER_GATEWAY_ADDRESS *p = a->FirstGatewayAddress; p; p = p->Next)
        if (p->Address.lpSockaddr->sa_family == AF_INET) {
            gw = ((SOCKADDR_IN *)p->Address.lpSockaddr)->sin_addr.s_addr;
            break;
        }
    free(list);
    result(s, ADDRESS, src && gw ? PASS : WARN,
           src     ? (gw ? "Address and gateway present" : "No IPv4 gateway")
           : apipa ? "Self-assigned address"
                   : "No preferred IPv4 address");
    pingRouter(s, src, gw);
}
// No redirects, cookies or automatic authentication. Only check public test endpoints.
static void web(Scan *s, int secure) {
    int i = secure ? HTTPS : PORTAL;
    HINTERNET h = WinHttpOpen(L"AirCheck/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0),
              c = NULL, r = NULL;
    DWORD code = 0, size = sizeof code,
          flags =
              WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    if (h) {
        WinHttpSetTimeouts(h, 3500, 3500, 3500, 3500);
        c = WinHttpConnect(h, secure ? L"example.com" : L"www.msftconnecttest.com",
                           secure ? 443 : 80, 0);
    }
    if (c)
        r = WinHttpOpenRequest(c, L"GET", secure ? L"/" : L"/connecttest.txt", NULL, NULL, NULL,
                               secure ? WINHTTP_FLAG_SECURE : 0);
    if (r && WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &flags, sizeof flags) &&
        WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) &&
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &code,
                            &size, NULL)) {
        if (secure)
            result(s, i, code == 200 ? PASS : WARN, "example.com   /   HTTPS %lu", code);
        else {
            char buf[65] = {0};
            DWORD got = 0, n = 0;
            while (code == 200 && n < 64 && WinHttpReadData(r, buf + n, 64 - n, &got) && got)
                n += got;
            int ok = code == 200 && !strcmp(buf, "Microsoft Connect Test");
            result(s, i, ok ? PASS : WARN,
                   ok ? "Expected Microsoft response" : "Unexpected response   /   HTTP %lu", code);
        }
    } else
        result(s, i, secure ? FAIL : SKIP, "No response   /   Windows error %lu", GetLastError());
    if (r)
        WinHttpCloseHandle(r);
    if (c)
        WinHttpCloseHandle(c);
    if (h)
        WinHttpCloseHandle(h);
}
static DWORD WINAPI worker(void *unused) {
    (void)unused;
    Scan *s = &working;
    memset(s, 0, sizeof *s);
    SYSTEMTIME t;
    GetLocalTime(&t);
    snprintf(s->time, sizeof s->time, "%04d-%02d-%02d   %02d:%02d:%02d", t.wYear, t.wMonth, t.wDay,
             t.wHour, t.wMinute, t.wSecond);
    local(s);
    ADDRINFOA *info = NULL;
    int err = getaddrinfo("example.com", NULL, NULL, &info);
    if (info)
        freeaddrinfo(info);
    result(s, DNS, err ? FAIL : PASS, err ? "Lookup failed   /   Error %d" : "example.com resolved",
           err);
    web(s, 0);
    web(s, 1);
    SendMessage(app, READY, 0, 0);
    return 0;
}
static void exportReport(void) {
    WCHAR path[MAX_PATH] = L"AirCheck.txt";
    OPENFILENAMEW f = {0};
    f.lStructSize = sizeof f;
    f.hwndOwner = app;
    f.lpstrFile = path;
    f.nMaxFile = MAX_PATH;
    f.lpstrFilter = L"Text report\0*.txt\0";
    f.lpstrDefExt = L"txt";
    f.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&f))
        return;
    FILE *out = _wfopen(path, L"wt");
    if (out) {
        Advice a = diagnose(&shown);
        fprintf(out, "AirCheck 1.0 | %s (local)\n%s\n%s\n\n", shown.time, a.title, a.tip);
        for (int i = 0; i < COUNT; i++) {
            Row r = shown.rows[i];
            fprintf(out, "%-16s %-8s %s\n", labels[i], status[r.state],
                    r.detail[0] ? r.detail : "Skipped");
        }
        fprintf(out, "\nDNS and web tests use Windows routing and may use another interface.\n");
        int bad = ferror(out);
        if (!fclose(out) && !bad)
            return;
    }
    MessageBox(app, "Could not save the complete report. Try another folder.", "AirCheck",
               MB_ICONERROR);
}
#define NAVY RGB(17, 35, 59)
#define MINT RGB(97, 232, 198)
#define GRAY RGB(77, 96, 118)
#define WHITE RGB(255, 255, 255)
static int dpi;
static int px(int x) { return MulDiv(x, dpi, 96); }
static RECT box(int x, int y, int w, int h) { return (RECT){px(x), px(y), px(x + w), px(y + h)}; }
static void fill(HDC dc, RECT r, COLORREF color) {
    HBRUSH b = CreateSolidBrush(color);
    FillRect(dc, &r, b);
    DeleteObject(b);
}
static void label(HDC dc, RECT r, const char *str, int size, int bold, COLORREF color, UINT flags) {
    HFONT f = CreateFont(-px(size), 0, 0, 0, bold ? 600 : 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                         CLEARTYPE_QUALITY, 0, "Segoe UI");
    HGDIOBJ old = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawText(dc, str, -1, &r, flags | DT_NOPREFIX);
    SelectObject(dc, old);
    DeleteObject(f);
}
#define LINE (DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS)
static void paint(HDC dc) {
    fill(dc, box(0, 0, 660, 600), RGB(240, 245, 249));
    fill(dc, box(0, 0, 660, 164), NAVY);
    for (int i = 0; i < 4; i++)
        fill(dc, box(25 + 7 * i, 36 - 5 * i, 5, 5 + i * 5), MINT);
    label(dc, box(62, 13, 210, 34), "AirCheck", 21, 1, WHITE, LINE);
    label(dc, box(310, 15, 325, 30), done ? shown.time : "WINDOWS   /   WI-FI DIAGNOSTICS", 13, 1,
          MINT, LINE | DT_RIGHT);
    Advice a =
        done ? diagnose(&shown)
        : phase == -1
            ? (Advice){"Ready to check your connection",
                       "Run seven checks from your Wi-Fi adapter to secure web access. AirCheck "
                       "contacts Microsoft and example.com. No settings are changed."}
            : (Advice){"Checking your connection...",
                       "Waiting for Windows and the test sites to respond. Some checks may take "
                       "longer when you are offline."};
    label(dc, box(24, 54, 615, 40), a.title, 26, 1, WHITE, LINE);
    label(dc, box(25, 101, 610, 61), a.tip, 15, 0, RGB(208, 225, 242), DT_WORDBREAK);
    COLORREF colors[] = {GRAY, RGB(0, 113, 90), RGB(152, 86, 0), RGB(179, 47, 60)};
    for (int i = 0; i < COUNT; i++) {
        int y = 182 + i * 44;
        Row r = shown.rows[i];
        int pending = !done && (phase < 0 || i > phase);
        fill(dc, box(20, y, 620, 43), WHITE);
        fill(dc, box(34, y + 17, 8, 8), pending ? RGB(193, 207, 219) : colors[r.state]);
        label(dc, box(55, y, 142, 42), labels[i], 15, 1, NAVY, LINE);
        label(dc, box(202, y, 338, 42),
              r.detail[0] ? r.detail
              : pending   ? (phase == -1 ? "" : "Pending")
                          : "Skipped",
              14, 0, GRAY, LINE);
        label(dc, box(542, y, 80, 42), pending ? "-" : status[r.state], 13, 1, colors[r.state],
              LINE | DT_RIGHT);
    }
    label(dc, box(24, 494, 612, 29),
          "DNS and web checks use Windows routing. Ethernet or a VPN may affect results.", 13, 0,
          GRAY, LINE);
}
static LRESULT CALLBACK windowProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        paint(dc);
        EndPaint(w, &p);
        return 0;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *d = (void *)lp;
        int primary = d->CtlID == 1, off = d->itemState & ODS_DISABLED;
        fill(d->hDC, d->rcItem,
             off                             ? RGB(221, 230, 237)
             : (d->itemState & ODS_SELECTED) ? RGB(174, 218, 215)
             : primary                       ? MINT
                                             : WHITE);
        label(d->hDC, d->rcItem,
              primary ? (off    ? "Checking..."
                         : done ? "Run again"
                                : "Run checks")
                      : "Save report",
              16, 1, off ? GRAY : NAVY, LINE | DT_CENTER);
        if (d->itemState & ODS_FOCUS) {
            RECT r = d->rcItem;
            InflateRect(&r, -3, -3);
            DrawFocusRect(d->hDC, &r);
        }
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == 1 && (done || phase == -1)) {
            done = 0;
            phase = -1;
            memset(&shown, 0, sizeof shown);
            EnableWindow(run, FALSE);
            EnableWindow(save, FALSE);
            HANDLE th = CreateThread(NULL, 0, worker, NULL, 0, NULL);
            if (th) {
                phase = -2;
                CloseHandle(th);
            } else {
                EnableWindow(run, TRUE);
                MessageBox(w, "Could not start checks.", "AirCheck", MB_ICONERROR);
            }
            InvalidateRect(w, NULL, FALSE);
        } else if (LOWORD(wp) == 2 && done)
            exportReport();
        return 0;
    case STEP:
        if (wp < COUNT) {
            shown.rows[wp] = working.rows[wp];
            phase = (int)wp;
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case READY:
        shown = working;
        done = 1;
        EnableWindow(run, TRUE);
        EnableWindow(save, TRUE);
        SetWindowText(run, "Run again");
        SetFocus(run);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProc(w, m, wp, lp);
}
int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show) {
    (void)prev;
    (void)cmd;
    SetProcessDPIAware();
    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws)) {
        MessageBox(NULL, "Windows networking unavailable.", "AirCheck", MB_ICONERROR);
        return 1;
    }
    RECT work;
    SystemParametersInfo(SPI_GETWORKAREA, 0, &work, 0);
    dpi = GetDpiForSystem();
    if (px(600) > work.bottom - work.top - 55)
        dpi = (work.bottom - work.top - 55) * 96 / 600;
    WNDCLASS wc = {0};
    wc.hInstance = inst;
    wc.lpszClassName = "AirCheckMain";
    wc.lpfnWndProc = windowProc;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    if (!RegisterClass(&wc))
        return 1;
    DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT r = box(0, 0, 660, 600);
    AdjustWindowRect(&r, style, FALSE);
    int width = r.right - r.left, height = r.bottom - r.top;
    app = CreateWindow(wc.lpszClassName, "AirCheck  |  Wi-Fi diagnostics", style,
                       (work.left + work.right - width) / 2, (work.top + work.bottom - height) / 2,
                       width, height, NULL, NULL, inst, NULL);
    if (!app)
        return 1;
    DWORD bs = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW;
    run = CreateWindow("BUTTON", "Run checks", bs, px(20), px(536), px(385), px(44), app, (HMENU)1,
                       inst, NULL);
    save = CreateWindow("BUTTON", "Save report", bs | WS_DISABLED, px(416), px(536), px(224),
                        px(44), app, (HMENU)2, inst, NULL);
    ShowWindow(app, show);
    SetFocus(run);
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB && done) {
            SetFocus(GetFocus() == run ? save : run);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    return 0;
}
