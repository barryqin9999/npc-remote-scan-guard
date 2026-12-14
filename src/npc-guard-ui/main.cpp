#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "pipe_client.hpp"
#include <commctrl.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uxtheme.lib")

namespace {

// --- Color Palette (Modern Slate & Blue Security Console) ---
constexpr COLORREF CLR_HEADER_BG      = RGB(15, 23, 42);    // #0F172A
constexpr COLORREF CLR_HEADER_SUB     = RGB(148, 163, 184); // #94A3B8
constexpr COLORREF CLR_CANVAS_BG      = RGB(241, 245, 249); // #F1F5F9
constexpr COLORREF CLR_CARD_BG        = RGB(255, 255, 255); // #FFFFFF
constexpr COLORREF CLR_CARD_BORDER    = RGB(226, 232, 240); // #E2E8F0
constexpr COLORREF CLR_TEXT_PRIMARY   = RGB(15, 23, 42);    // #0F172A
constexpr COLORREF CLR_TEXT_SECONDARY = RGB(100, 116, 139); // #64748B
constexpr COLORREF CLR_TEXT_MUTED     = RGB(148, 163, 184); // #94A3B8
constexpr COLORREF CLR_PRIMARY        = RGB(37, 99, 235);   // #2563EB
constexpr COLORREF CLR_PRIMARY_HOVER  = RGB(29, 78, 216);   // #1D4ED8
constexpr COLORREF CLR_SUCCESS        = RGB(5, 150, 105);   // #059669
constexpr COLORREF CLR_SUCCESS_HOVER  = RGB(4, 120, 87);    // #047857
constexpr COLORREF CLR_SUCCESS_SOFT   = RGB(209, 250, 229); // #D1FAE5
constexpr COLORREF CLR_WARNING        = RGB(217, 119, 6);   // #D97706
constexpr COLORREF CLR_WARNING_HOVER  = RGB(180, 83, 9);    // #B45309
constexpr COLORREF CLR_WARNING_SOFT   = RGB(254, 243, 199); // #FEF3C7
constexpr COLORREF CLR_DANGER         = RGB(220, 38, 38);   // #DC2626
constexpr COLORREF CLR_DANGER_HOVER   = RGB(185, 28, 28);   // #B91C1C
constexpr COLORREF CLR_DANGER_SOFT    = RGB(254, 226, 226); // #FEE2E2
constexpr COLORREF CLR_SEC_BG         = RGB(255, 255, 255);
constexpr COLORREF CLR_SEC_HOVER      = RGB(241, 245, 249);
constexpr COLORREF CLR_SEC_BORDER     = RGB(203, 213, 225); // #CBD5E1
constexpr COLORREF CLR_STATUS_BG      = RGB(248, 250, 252); // #F8FAFC
constexpr COLORREF CLR_DIVIDER        = RGB(226, 232, 240);

enum BtnStyle { BTN_SECONDARY = 0, BTN_PRIMARY, BTN_SUCCESS, BTN_WARNING, BTN_DANGER };

enum ControlId {
    ID_NAV_0 = 100,
    ID_NAV_1,
    ID_NAV_2,
    ID_NAV_3,
    ID_REFRESH,
    ID_AUTO,
    ID_OBSERVE,
    ID_ENFORCE,
    ID_ELEVATE,
    ID_UNBANSEL,
    ID_UNBAN,
    ID_REFRESH_BANS,
    ID_ADD,
    ID_REMOVE,
    ID_SAVE,
    ID_RELOAD,
    ID_START,
    ID_STOP
};

struct StatusSnapshot {
    bool valid = false;
    int last_error_code = 0;
    std::wstring last_error_msg;
    std::wstring mode;
    std::wstring uptime_str;
    bool lockout_guard_active = false;
    std::wstring lockout_guard_until_utc;
    bool degraded_read_only = false;
    std::wstring npc_pid;
    std::wstring mmf_ban_seq;
    std::wstring log_level;
    std::wstring diag_until_utc;
    std::wstring private_commit_mib;
    std::wstring active_bans;
    std::wstring whitelist_count;
    std::wstring npc_blocked_total;
    std::wstring npc_allowed_total;
    std::wstring npc_active_conns;
    std::wstring npc_peak_conns;
    std::wstring events_131_total;
    std::wstring events_140_total;
    std::wstring events_4740_total;
    std::wstring events_4625_enabled_user;
    std::wstring skipped_ambiguous;
    std::wstring micro_status, scan_status, scan_counts, scan_bans;
    std::wstring slow_auth_bans, slow_scan_bans, dist_scan_bans, scan_storm, watched_subnets;
};

static const char* kConfigKeys[23] = {
    "log_level", "log_retention_days", "log_max_total_mib",
    "threshold_strikes", "strike_window_minutes", "debounce_seconds",
    "first_ban_hours", "second_ban_days", "max_ban_days",
    "recurrence_window_hours", "lockout_guard_minutes", "ddns_whitelist_domains",
    "ddns_refresh_seconds", "micro_delay_enabled", "micro_delay_min_ms",
    "micro_delay_max_ms", "micro_delay_max_slots",
    "scan_guard_enabled", "scan_short_conn_max_ms", "scan_window_seconds",
    "scan_threshold_count", "scan_debounce_ms", "scan_ban_hours"
};

static const wchar_t* kConfigLabels[23] = {
    L"日志档位 (A/B/C)", L"日志保留天数", L"日志最大总量 (MiB)",
    L"失败封禁阈值", L"失败计数窗口 (分钟)", L"去抖间隔 (秒)",
    L"首次封禁时长 (小时)", L"二次封禁时长 (天)", L"最长封禁时长 (天)",
    L"复发累加窗口 (小时)", L"锁号保护时长 (分钟)", L"DDNS 域名 (逗号分隔)",
    L"DDNS 刷新间隔 (秒)", L"启用连接微延迟", L"最小微延迟 (毫秒)",
    L"最大微延迟 (毫秒)", L"最大微延迟槽位",
    L"Scan guard", L"Short connection max (ms)", L"Scan window (s)",
    L"Scan threshold", L"Scan debounce (ms)", L"Scan ban (hours)"
};

static const wchar_t* kNavTitles[4] = {
    L"状态总览", L"活跃封禁", L"白名单管理", L"规则与诊断"
};

// Global state
static HWND g_win = nullptr;
static HWND g_pages[4]{};
static HWND g_bans = nullptr;
static HWND g_statlist = nullptr;
static HWND g_ddnslist = nullptr;
static HWND g_ipedit = nullptr;
static HWND g_whiteedit = nullptr;
static HWND g_autoref = nullptr;
static HWND g_diag = nullptr;
static HWND g_fields[23]{};
static HWND g_fieldLabels[23]{};
static HWND g_elevateBtn = nullptr;
static HWND g_p0Btns[3]{};      // refresh, observe, enforce
static HWND g_p1Btns[3]{};      // unbansel, unban, refresh_bans
static HWND g_p2Btns[2]{};      // add, remove
static HWND g_p2Labels[2]{};    // static, ddns headers
static HWND g_p3Btns[4]{};      // save, reload, start, stop
static HWND g_p3DiagLabel = nullptr;

static HFONT g_fontBody = nullptr;
static HFONT g_fontBold = nullptr;
static HFONT g_fontTitle = nullptr;
static HFONT g_fontSub = nullptr;
static HFONT g_fontKpi = nullptr;
static HFONT g_fontSmall = nullptr;
static HFONT g_fontMono = nullptr;

static HBRUSH g_brCanvas = nullptr;
static HBRUSH g_brCard = nullptr;
static HICON g_appIcon = nullptr;
static HICON g_appIconSm = nullptr;

static UINT g_dpi = 96;
static int g_activeTab = 0;
static int g_hoverNav = -1;
static HWND g_hoverBtn = nullptr;
static RECT g_navRects[4]{};

static StatusSnapshot g_status;
static std::wstring g_statusText = L"就绪";
static int g_statusTone = 0; // 0=ok, 1=warn, 2=err
static bool g_isElevated = false;

static std::wstring g_suffix;
static std::wstring g_smokeout;
static bool g_smoke = false;
static bool g_noElevate = false;
static int g_smokeCode = 0;
static std::vector<std::pair<std::string, Reply>> g_smokeResults;

// --- DPI Helpers ---
static int S(int px) { return MulDiv(px, static_cast<int>(g_dpi), 96); }

static UINT QueryDpi(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    static auto fn = reinterpret_cast<GetDpiForWindowFn>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
    if (fn && hwnd) {
        UINT d = fn(hwnd);
        if (d >= 96) return d;
    }
    HDC hdc = GetDC(hwnd);
    UINT d = hdc ? static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSX)) : 96;
    if (hdc) ReleaseDC(hwnd, hdc);
    return d >= 96 ? d : 96;
}

static void ApplyDarkTitleBar(HWND hwnd) {
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (!dwm) return;
    using DwmSetAttrFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto fn = reinterpret_cast<DwmSetAttrFn>(GetProcAddress(dwm, "DwmSetWindowAttribute"));
    if (fn) {
        BOOL dark = TRUE;
        fn(hwnd, 20, &dark, sizeof(dark)); // DWMWA_USE_IMMERSIVE_DARK_MODE
        COLORREF caption = CLR_HEADER_BG;
        COLORREF text = RGB(248, 250, 252);
        fn(hwnd, 35, &caption, sizeof(caption)); // DWMWA_CAPTION_COLOR
        fn(hwnd, 36, &text, sizeof(text));       // DWMWA_TEXT_COLOR
    }
    FreeLibrary(dwm);
}

static bool CheckIsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD size = sizeof(elev);
    bool ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &size) != FALSE;
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

static bool RelaunchElevated(int showCmd) {
    wchar_t exePath[MAX_PATH * 2]{};
    DWORD len = GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath)));
    if (len == 0 || len >= std::size(exePath)) return false;
    std::wstring params = L"--no-elevate";
    if (!g_suffix.empty()) {
        params += L" --pipe-suffix \"" + g_suffix + L"\"";
    }
    HINSTANCE res = ShellExecuteW(g_win, L"runas", exePath, params.c_str(), nullptr, showCmd);
    return reinterpret_cast<INT_PTR>(res) > 32;
}

static void RecreateFonts() {
    auto kill = [](HFONT& f) { if (f) { DeleteObject(f); f = nullptr; } };
    kill(g_fontBody);
    kill(g_fontBold);
    kill(g_fontTitle);
    kill(g_fontSub);
    kill(g_fontKpi);
    kill(g_fontSmall);
    kill(g_fontMono);

    auto make = [](int pt, int weight, const wchar_t* face) {
        return CreateFontW(-S(pt), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
    };
    g_fontBody  = make(14, FW_NORMAL,   L"Microsoft YaHei UI");
    g_fontBold  = make(14, FW_SEMIBOLD, L"Microsoft YaHei UI");
    g_fontTitle = make(20, FW_BOLD,     L"Microsoft YaHei UI");
    g_fontSub   = make(12, FW_NORMAL,   L"Microsoft YaHei UI");
    g_fontKpi   = make(24, FW_BOLD,     L"Microsoft YaHei UI");
    g_fontSmall = make(12, FW_NORMAL,   L"Microsoft YaHei UI");
    g_fontMono  = make(13, FW_NORMAL,   L"Consolas");
}

static std::wstring TextOf(HWND h) {
    int n = GetWindowTextLengthW(h);
    std::wstring s(static_cast<size_t>(n) + 1, L'\0');
    GetWindowTextW(h, s.data(), n + 1);
    s.resize(static_cast<size_t>(n));
    return s;
}

static std::wstring JsonVal(const Json& j) {
    if (j.type == Json::Type::Bool) return j.truth() ? L"是" : L"否";
    if (j.type == Json::Type::Null) return L"—";
    return wide(j.value);
}

static std::wstring FormatUptime(const Json& j) {
    if (j.type != Json::Type::Number) return L"—";
    long long sec = std::strtoll(j.value.c_str(), nullptr, 10);
    if (sec < 0) return L"—";
    long long d = sec / 86400; sec %= 86400;
    long long h = sec / 3600;  sec %= 3600;
    long long m = sec / 60;    sec %= 60;
    std::wostringstream o;
    if (d > 0) o << d << L" 天 ";
    if (h > 0 || d > 0) o << h << L" 小时 ";
    if (m > 0 || h > 0 || d > 0) o << m << L" 分 ";
    o << sec << L" 秒";
    return o.str();
}

static std::wstring NowTimeStr() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wostringstream o;
    o << std::setfill(L'0') << std::setw(2) << st.wHour << L":"
      << std::setw(2) << st.wMinute << L":" << std::setw(2) << st.wSecond;
    return o.str();
}

// --- Custom Drawing Helpers ---
static void FillRoundRect(HDC dc, const RECT& r, int radius, COLORREF fill, COLORREF border, int borderWidth = 1) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, borderWidth, border);
    HGDIOBJ oldBr = SelectObject(dc, br);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, radius, radius);
    SelectObject(dc, oldPen);
    SelectObject(dc, oldBr);
    DeleteObject(pen);
    DeleteObject(br);
}

static void DrawBtn(const DRAWITEMSTRUCT* dis) {
    HDC dc = dis->hDC;
    RECT rc = dis->rcItem;
    BtnStyle style = static_cast<BtnStyle>(GetWindowLongPtrW(dis->hwndItem, GWLP_USERDATA));
    bool hover = (g_hoverBtn == dis->hwndItem);
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;

    COLORREF bg = CLR_SEC_BG;
    COLORREF bd = CLR_SEC_BORDER;
    COLORREF fg = CLR_TEXT_PRIMARY;

    switch (style) {
        case BTN_PRIMARY:
            bg = pressed ? RGB(30, 64, 175) : (hover ? CLR_PRIMARY_HOVER : CLR_PRIMARY);
            bd = bg; fg = RGB(255, 255, 255); break;
        case BTN_SUCCESS:
            bg = pressed ? RGB(6, 95, 70) : (hover ? CLR_SUCCESS_HOVER : CLR_SUCCESS);
            bd = bg; fg = RGB(255, 255, 255); break;
        case BTN_WARNING:
            bg = pressed ? RGB(146, 64, 14) : (hover ? CLR_WARNING_HOVER : CLR_WARNING);
            bd = bg; fg = RGB(255, 255, 255); break;
        case BTN_DANGER:
            bg = pressed ? RGB(153, 27, 27) : (hover ? CLR_DANGER_HOVER : CLR_DANGER);
            bd = bg; fg = RGB(255, 255, 255); break;
        default:
            bg = pressed ? RGB(226, 232, 240) : (hover ? CLR_SEC_HOVER : CLR_SEC_BG);
            bd = CLR_SEC_BORDER; fg = CLR_TEXT_PRIMARY; break;
    }
    if (disabled) {
        bg = RGB(226, 232, 240);
        bd = RGB(203, 213, 225);
        fg = CLR_TEXT_MUTED;
    }

    // Paint parent background behind corners
    HBRUSH pbr = CreateSolidBrush(CLR_CARD_BG);
    FillRect(dc, &rc, pbr);
    DeleteObject(pbr);

    FillRoundRect(dc, rc, S(8), bg, bd, 1);

    std::wstring text = TextOf(dis->hwndItem);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, fg);
    HGDIOBJ oldFont = SelectObject(dc, style == BTN_SECONDARY ? g_fontBody : g_fontBold);
    DrawTextW(dc, text.c_str(), -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, oldFont);

    if (dis->itemState & ODS_FOCUS) {
        RECT fr = rc;
        InflateRect(&fr, -S(3), -S(3));
        DrawFocusRect(dc, &fr);
    }
}

static LRESULT CALLBACK BtnHoverProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    if (m == WM_MOUSEMOVE) {
        if (g_hoverBtn != h) {
            g_hoverBtn = h;
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if (m == WM_MOUSELEAVE) {
        if (g_hoverBtn == h) {
            g_hoverBtn = nullptr;
            InvalidateRect(h, nullptr, FALSE);
        }
    }
    return DefSubclassProc(h, m, w, l);
}

static HWND MakeCtrl(HWND parent, const wchar_t* cls, const wchar_t* txt,
                     DWORD style, int id = 0, DWORD ex = 0, HFONT f = nullptr) {
    HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style,
                             0, 0, 10, 10, parent,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                             GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(f ? f : g_fontBody), TRUE);
    return c;
}

static HWND MakeButton(HWND parent, const wchar_t* txt, int id, BtnStyle style) {
    HWND b = MakeCtrl(parent, L"BUTTON", txt, BS_OWNERDRAW | WS_TABSTOP, id);
    SetWindowLongPtrW(b, GWLP_USERDATA, static_cast<LONG_PTR>(style));
    SetWindowSubclass(b, BtnHoverProc, 2, 0);
    return b;
}

// --- Pipe Communication & State Binding ---
static void SetNote(const std::string& cmd, const Reply& r) {
    std::wstring s = L"[" + NowTimeStr() + L"] " + wide(cmd) + L"：";
    if (r.ok) {
        s += L"成功";
        g_statusTone = 0;
    } else {
        s += L"失败 code=" + std::to_wstring(r.code);
        if (r.code == 3) s += L"（权限不足，请以管理员身份运行）";
        else if (r.code == 4) s += L"（服务未运行或管道不可用）";
        else if (r.code == 6) s += L"（降级只读）";
        if (!r.error.empty()) s += L"：" + wide(r.error);
        g_statusTone = (r.code == 6) ? 1 : 2;
    }
    g_statusText = s;
    if (g_win) {
        RECT rc{};
        GetClientRect(g_win, &rc);
        RECT sb{0, rc.bottom - S(34), rc.right, rc.bottom};
        InvalidateRect(g_win, &sb, FALSE);
    }
}

static Reply CallPipe(const std::string& cmd, const std::string& args = "{}") {
    Reply r = request(g_suffix, cmd, args);
    SetNote(cmd, r);
    return r;
}

static void BindStatus(const Reply& r) {
    if (!r.ok) {
        g_status.valid = false;
        g_status.last_error_code = r.code;
        g_status.last_error_msg = wide(r.error);
    } else {
        const Json& d = r.data;
        g_status.valid = true;
        g_status.last_error_code = 0;
        g_status.last_error_msg.clear();
        g_status.mode = JsonVal(d.get("mode"));
        g_status.uptime_str = FormatUptime(d.get("uptime_sec"));
        g_status.lockout_guard_active = d.get("lockout_guard_active").truth();
        g_status.lockout_guard_until_utc = JsonVal(d.get("lockout_guard_until_utc"));
        g_status.degraded_read_only = d.get("degraded_read_only").truth();
        g_status.npc_pid = JsonVal(d.get("npc_pid"));
        g_status.mmf_ban_seq = JsonVal(d.get("mmf_ban_seq"));
        g_status.log_level = JsonVal(d.get("log_level"));
        g_status.diag_until_utc = JsonVal(d.get("diag_until_utc"));
        if (d.get("private_commit_bytes").type == Json::Type::Number) {
            std::wostringstream o;
            o << std::fixed << std::setprecision(2)
              << (std::strtod(d.get("private_commit_bytes").value.c_str(), nullptr) / 1048576.0)
              << L" MiB";
            g_status.private_commit_mib = o.str();
        } else {
            g_status.private_commit_mib = L"—";
        }
        g_status.active_bans = JsonVal(d.get("active_bans"));
        g_status.whitelist_count = JsonVal(d.get("whitelist_count"));
        g_status.npc_blocked_total = JsonVal(d.get("npc_blocked_total"));
        g_status.npc_allowed_total = JsonVal(d.get("npc_allowed_total"));
        g_status.npc_active_conns = JsonVal(d.get("npc_active_conns"));
        g_status.npc_peak_conns = JsonVal(d.get("npc_peak_conns"));
        g_status.events_131_total = JsonVal(d.get("events_131_total"));
        g_status.events_140_total = JsonVal(d.get("events_140_total"));
        g_status.events_4740_total = JsonVal(d.get("events_4740_total"));
        g_status.events_4625_enabled_user = JsonVal(d.get("events_4625_enabled_user"));
        g_status.skipped_ambiguous = JsonVal(d.get("skipped_ambiguous"));
        g_status.micro_status = (d.get("micro_delay_enabled").truth() ? L"ON " : L"OFF ") + JsonVal(d.get("micro_delay_min_ms")) + L"-" + JsonVal(d.get("micro_delay_max_ms")) + L"ms " + JsonVal(d.get("active_delay_slots")) + L"/" + JsonVal(d.get("micro_delay_max_slots")) + L" / " + JsonVal(d.get("delay_slot_overflows"));
        g_status.scan_status = d.get("scan_guard_enabled").truth() ? L"ON" : L"OFF";
        g_status.scan_counts = JsonVal(d.get("short_conn_total")) + L" / " + JsonVal(d.get("short_conn_ring_overflows"));
        g_status.scan_bans = JsonVal(d.get("scan_bans_total")) + L" / " + JsonVal(d.get("scan_would_ban_total"));
        g_status.slow_auth_bans = JsonVal(d.get("slow_bans_total"));
        g_status.slow_scan_bans = JsonVal(d.get("slow_scan_bans_total"));
        g_status.dist_scan_bans = JsonVal(d.get("dist_scan_bans_total"));
        g_status.scan_storm = d.get("scan_storm_active").truth() ? L"ON" : L"OFF";
        g_status.watched_subnets = JsonVal(d.get("watched_subnets_count"));
    }

    if (g_elevateBtn) {
        ShowWindow(g_elevateBtn, (!g_status.valid && g_status.last_error_code == 3) ? SW_SHOW : SW_HIDE);
    }
    if (g_pages[0]) InvalidateRect(g_pages[0], nullptr, FALSE);
    if (g_win) {
        RECT rc{};
        GetClientRect(g_win, &rc);
        RECT hdr{0, 0, rc.right, S(76)};
        InvalidateRect(g_win, &hdr, FALSE);
    }
}

static void BindBans(const Json& d) {
    ListView_DeleteAllItems(g_bans);
    for (const auto& b : d.get("bans").array) {
        int row = ListView_GetItemCount(g_bans);
        std::wstring ip = JsonVal(b.get("ip"));
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = row;
        item.pszText = ip.data();
        ListView_InsertItem(g_bans, &item);

        std::wstring fam = JsonVal(b.get("family"));
        if (fam == L"4") fam = L"IPv4";
        else if (fam == L"6") fam = L"IPv6";
        std::wstring lvl = L"Lv." + JsonVal(b.get("level"));
        std::wstring strikes = JsonVal(b.get("strike_count"));
        std::wstring bannedAt = JsonVal(b.get("banned_at_utc"));
        std::wstring expiresAt = JsonVal(b.get("expires_at_utc"));
        std::wstring kind = b.get("is_lockout_cooldown").truth() ? L"锁号冷却" : L"常规封禁";

        std::wstring cols[6] = {fam, lvl, strikes, bannedAt, expiresAt, kind};
        for (int i = 0; i < 6; ++i) {
            ListView_SetItemText(g_bans, row, i + 1, cols[i].data());
        }
    }
}

static void BindWhite(const Json& d) {
    SendMessageW(g_statlist, LB_RESETCONTENT, 0, 0);
    SendMessageW(g_ddnslist, LB_RESETCONTENT, 0, 0);
    for (const auto& v : d.get("static_entries").array) {
        auto s = JsonVal(v);
        SendMessageW(g_statlist, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.c_str()));
    }
    for (const auto& v : d.get("ddns_entries").array) {
        auto s = JsonVal(v);
        SendMessageW(g_ddnslist, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.c_str()));
    }
}

static void BindConfig(const Json& d) {
    for (int i = 0; i < 23; ++i) {
        const Json& v = d.get(kConfigKeys[i]);
        if ((i == 13 || i == 17)) {
            SendMessageW(g_fields[i], BM_SETCHECK, v.truth() ? BST_CHECKED : BST_UNCHECKED, 0);
        } else {
            std::wstring s;
            if (i == 11) {
                for (const auto& x : v.array) {
                    if (!s.empty()) s += L", ";
                    s += wide(x.value);
                }
            } else {
                s = JsonVal(v);
                if (s == L"—") s.clear();
            }
            SetWindowTextW(g_fields[i], s.c_str());
        }
    }
}

static Reply RefreshOne(const std::string& cmd) {
    Reply r = CallPipe(cmd);
    if (cmd == "status") {
        BindStatus(r);
    } else if (r.ok) {
        if (cmd == "bans.list") BindBans(r.data);
        else if (cmd == "whitelist.list") BindWhite(r.data);
        else if (cmd == "config.get") BindConfig(r.data);
    }
    return r;
}

static void RefreshAll() {
    for (const char* c : {"status", "bans.list", "whitelist.list", "config.get"}) {
        RefreshOne(c);
    }
}

static std::string ArgJson(const char* k, const std::wstring& v) {
    return "{" + Json::quote(k) + ":" + Json::quote(narrow(v)) + "}";
}

static void PerformAction(const char* cmd, const std::string& a, const char* reload) {
    Reply r = CallPipe(cmd, a);
    if (r.ok && reload) {
        RefreshOne(reload);
        SetNote(cmd, r);
    }
}

static std::string BuildConfigArgs() {
    std::string s = "{";
    for (int i = 0; i < 23; ++i) {
        if (i) s += ',';
        s += Json::quote(kConfigKeys[i]) + ":";
        if ((i == 13 || i == 17)) {
            s += (SendMessageW(g_fields[i], BM_GETCHECK, 0, 0) == BST_CHECKED) ? "true" : "false";
        } else if (i == 0) {
            s += Json::quote(narrow(TextOf(g_fields[i])));
        } else if (i == 11) {
            s += '[';
            std::wstring in = TextOf(g_fields[i]);
            size_t p = 0;
            bool first = true;
            while (p <= in.size()) {
                size_t q = in.find(L',', p);
                if (q == std::wstring::npos) q = in.size();
                auto v = in.substr(p, q - p);
                size_t a = v.find_first_not_of(L" \t\r\n");
                size_t b = v.find_last_not_of(L" \t\r\n");
                if (a != std::wstring::npos) {
                    if (!first) s += ',';
                    s += Json::quote(narrow(v.substr(a, b - a + 1)));
                    first = false;
                }
                if (q == in.size()) break;
                p = q + 1;
            }
            s += ']';
        } else {
            std::wstring v = TextOf(g_fields[i]);
            if (v.empty() || v.find_first_not_of(L"0123456789") != std::wstring::npos) return {};
            s += narrow(v);
        }
    }
    return s + '}';
}

// --- Layout ---
static void LayoutAll() {
    if (!g_win) return;
    RECT rc{};
    GetClientRect(g_win, &rc);
    const int W = rc.right;
    const int H = rc.bottom;

    const int headerH = S(72);
    const int navH = S(44);
    const int statusH = S(32);
    const int pad = S(16);
    const int pageTop = headerH + navH;
    const int pageH = std::max(S(200), H - pageTop - statusH);

    // Compute nav item rects
    int nx = pad;
    for (int i = 0; i < 4; ++i) {
        int nw = S(112);
        g_navRects[i] = {nx, headerH, nx + nw, headerH + navH};
        nx += nw + S(6);
    }

    for (int i = 0; i < 4; ++i) {
        if (g_pages[i]) {
            MoveWindow(g_pages[i], 0, pageTop, W, pageH, TRUE);
        }
    }

    // Page 0: Status Overview controls
    {
        const int barH = S(58);
        const int barY = pageH - pad - barH;
        const int btnH = S(34);
        const int btnY = barY + (barH - btnH) / 2;

        // Elevate button inside banner
        MoveWindow(g_elevateBtn, W - pad - S(16) - S(160), pad + S(14), S(160), S(34), TRUE);

        // Bottom action bar
        MoveWindow(g_p0Btns[0], pad + S(16), btnY, S(104), btnH, TRUE); // 立即刷新
        MoveWindow(g_autoref, pad + S(136), btnY + S(4), S(160), S(26), TRUE);
        MoveWindow(g_p0Btns[2], W - pad - S(16) - S(132), btnY, S(132), btnH, TRUE); // 切换拦截模式
        MoveWindow(g_p0Btns[1], W - pad - S(16) - S(132) - S(10) - S(132), btnY, S(132), btnH, TRUE); // 切换观察模式
    }

    // Page 1: Active Bans
    {
        const int barH = S(58);
        const int barY = pageH - pad - barH;
        const int cardX = pad;
        const int cardW = W - pad * 2;
        const int lvH = std::max(S(120), barY - pad - pad - S(20));
        MoveWindow(g_bans, cardX + S(12), pad + S(12), cardW - S(24), lvH, TRUE);

        // Scale ListView columns
        const int baseCols[7] = {155, 72, 82, 82, 165, 165, 110};
        for (int i = 0; i < 7; ++i) {
            ListView_SetColumnWidth(g_bans, i, S(baseCols[i]));
        }

        const int btnH = S(34);
        const int btnY = barY + (barH - btnH) / 2;
        MoveWindow(g_p1Btns[0], cardX + S(16), btnY, S(124), btnH, TRUE); // 解封选中
        MoveWindow(g_ipedit, cardX + S(156), btnY + S(2), S(240), S(30), TRUE);
        MoveWindow(g_p1Btns[1], cardX + S(406), btnY, S(104), btnH, TRUE); // 手动解封
        MoveWindow(g_p1Btns[2], W - pad - S(16) - S(104), btnY, S(104), btnH, TRUE); // 刷新列表
    }

    // Page 2: Whitelist
    {
        const int barH = S(58);
        const int barY = pageH - pad - barH;
        const int gap = S(14);
        const int colW = (W - pad * 2 - gap) / 2;
        const int cardH = std::max(S(140), barY - pad - pad);

        MoveWindow(g_p2Labels[0], pad + S(16), pad + S(14), colW - S(32), S(24), TRUE);
        MoveWindow(g_statlist, pad + S(16), pad + S(44), colW - S(32), cardH - S(58), TRUE);

        int rx = pad + colW + gap;
        MoveWindow(g_p2Labels[1], rx + S(16), pad + S(14), colW - S(32), S(24), TRUE);
        MoveWindow(g_ddnslist, rx + S(16), pad + S(44), colW - S(32), cardH - S(58), TRUE);

        const int btnH = S(34);
        const int btnY = barY + (barH - btnH) / 2;
        MoveWindow(g_whiteedit, pad + S(16), btnY + S(2), S(280), S(30), TRUE);
        MoveWindow(g_p2Btns[0], pad + S(308), btnY, S(130), btnH, TRUE); // 添加
        MoveWindow(g_p2Btns[1], pad + S(448), btnY, S(112), btnH, TRUE); // 移除选中
    }

    // Page 3: Rules & Diagnostics
    {
        const int barH = S(58);
        const int barY = pageH - pad - barH;
        const int gap = S(14);
        const int colW = (W - pad * 2 - gap) / 2;
        const int cardH = std::max(S(240), barY - pad - pad);
        const int rowH = std::max(S(30), (cardH - S(52)) / 12);
        const int labelW = S(168);
        const int inputW = std::max(S(110), colW - S(36) - labelW - S(8));

        for (int i = 0; i < 23; ++i) {
            int col = i / 12;
            int row = i % 12;
            int cx = pad + col * (colW + gap) + S(16);
            int cy = pad + S(42) + row * rowH;
            MoveWindow(g_fieldLabels[i], cx, cy + S(4), labelW, S(24), TRUE);
            if ((i == 13 || i == 17)) {
                MoveWindow(g_fields[i], cx + labelW + S(6), cy + S(3), S(24), S(24), TRUE);
            } else {
                MoveWindow(g_fields[i], cx + labelW + S(6), cy, inputW, S(28), TRUE);
            }
        }

        const int btnH = S(34);
        const int btnY = barY + (barH - btnH) / 2;
        MoveWindow(g_p3Btns[0], pad + S(16), btnY, S(112), btnH, TRUE); // 保存并应用
        MoveWindow(g_p3Btns[1], pad + S(138), btnY, S(112), btnH, TRUE); // 热重载配置

        int rx = W - pad - S(16);
        MoveWindow(g_p3Btns[3], rx - S(100), btnY, S(100), btnH, TRUE); // 停止诊断
        rx -= S(100) + S(8);
        MoveWindow(g_p3Btns[2], rx - S(128), btnY, S(128), btnH, TRUE); // 开启 C 档诊断
        rx -= S(128) + S(10);
        MoveWindow(g_diag, rx - S(56), btnY + S(2), S(56), S(30), TRUE);
        rx -= S(56) + S(8);
        MoveWindow(g_p3DiagLabel, rx - S(118), btnY + S(7), S(118), S(22), TRUE);
    }

    InvalidateRect(g_win, nullptr, TRUE);
    for (int i = 0; i < 4; ++i) {
        if (g_pages[i]) InvalidateRect(g_pages[i], nullptr, TRUE);
    }
}

static void SelectTab(int index) {
    if (index < 0 || index >= 4) return;
    g_activeTab = index;
    for (int i = 0; i < 4; ++i) {
        ShowWindow(g_pages[i], i == g_activeTab ? SW_SHOW : SW_HIDE);
    }
    RECT rc{};
    GetClientRect(g_win, &rc);
    RECT nav{0, S(72), rc.right, S(72 + 44)};
    InvalidateRect(g_win, &nav, FALSE);
}

// --- Page Painting (Double-Buffered) ---
static void DrawKeyValueRows(HDC dc, const RECT& card, const wchar_t* title,
                             const std::vector<std::pair<std::wstring, std::wstring>>& rows) {
    FillRoundRect(dc, card, S(10), CLR_CARD_BG, CLR_CARD_BORDER);

    RECT tr{card.left + S(18), card.top + S(14), card.right - S(18), card.top + S(38)};
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, CLR_TEXT_PRIMARY);
    SelectObject(dc, g_fontBold);
    DrawTextW(dc, title, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Header divider
    HPEN pen = CreatePen(PS_SOLID, 1, CLR_DIVIDER);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    MoveToEx(dc, card.left + S(18), card.top + S(42), nullptr);
    LineTo(dc, card.right - S(18), card.top + S(42));
    SelectObject(dc, oldPen);
    DeleteObject(pen);

    int y = card.top + S(52);
    int avail = std::max(S(120), static_cast<int>(card.bottom - y - S(12)));
    int step = rows.empty() ? S(28) : std::min(S(32), std::max(S(24), avail / static_cast<int>(rows.size())));

    for (const auto& kv : rows) {
        RECT lr{card.left + S(18), y, card.left + S(175), y + step};
        RECT vr{card.left + S(178), y, card.right - S(18), y + step};
        SetTextColor(dc, CLR_TEXT_SECONDARY);
        SelectObject(dc, g_fontBody);
        DrawTextW(dc, kv.first.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        SetTextColor(dc, CLR_TEXT_PRIMARY);
        SelectObject(dc, g_fontMono);
        DrawTextW(dc, kv.second.c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        y += step;
    }
}

static void PaintPage0(HDC dc, const RECT& rc) {
    FillRect(dc, &rc, g_brCanvas);
    const int W = rc.right;
    const int H = rc.bottom;
    const int pad = S(16);
    const int gap = S(12);
    const int barH = S(58);
    const int barY = H - pad - barH;

    int topY = pad;

    // Contextual alert banner when disconnected / access denied
    if (!g_status.valid && g_status.last_error_code != 0) {
        const int bannerH = S(62);
        RECT br{pad, topY, W - pad, topY + bannerH};
        bool isAuth = (g_status.last_error_code == 3);
        FillRoundRect(dc, br, S(10), isAuth ? CLR_WARNING_SOFT : CLR_DANGER_SOFT,
                      isAuth ? RGB(251, 191, 36) : RGB(248, 113, 113));

        SetBkMode(dc, TRANSPARENT);
        RECT t1{br.left + S(18), br.top + S(10), br.right - S(190), br.top + S(32)};
        RECT t2{br.left + S(18), br.top + S(32), br.right - S(190), br.top + S(54)};
        SetTextColor(dc, isAuth ? RGB(146, 64, 14) : RGB(153, 27, 27));
        SelectObject(dc, g_fontBold);
        DrawTextW(dc, isAuth ? L"需要管理员权限才能连接 NPC-Guard 系统服务" : L"无法连接到 NPC-Guard 服务",
                  -1, &t1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SetTextColor(dc, isAuth ? RGB(180, 83, 9) : RGB(185, 28, 28));
        SelectObject(dc, g_fontSmall);
        std::wstring hint = isAuth
            ? L"服务端管理管道仅允许 SYSTEM 与 Administrators 访问（Win32 5），请点击右侧按钮提权重启。"
            : (L"请确认 NpcGuard 服务已启动（" + g_status.last_error_msg + L"）。");
        DrawTextW(dc, hint.c_str(), -1, &t2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        topY += bannerH + gap;
    }

    // 4 KPI Cards
    const int kpiH = S(96);
    const int kpiW = (W - pad * 2 - gap * 3) / 4;

    struct KpiItem {
        std::wstring label;
        std::wstring val;
        std::wstring sub;
        COLORREF accent;
    };

    std::wstring modeLabel = L"未连接";
    COLORREF modeColor = CLR_DANGER;
    if (g_status.valid) {
        if (g_status.mode == L"enforce") {
            modeLabel = L"拦截模式";
            modeColor = CLR_SUCCESS;
        } else if (g_status.mode == L"observe") {
            modeLabel = L"观察模式";
            modeColor = CLR_WARNING;
        } else {
            modeLabel = g_status.mode;
            modeColor = CLR_PRIMARY;
        }
    }

    std::vector<KpiItem> kpis = {
        {
            L"当前运行模式",
            modeLabel,
            g_status.valid ? (g_status.degraded_read_only ? L"降级只读中" : L"服务运行正常") : L"等待服务连接",
            modeColor
        },
        {
            L"当前活跃封禁",
            g_status.valid ? g_status.active_bans : L"—",
            g_status.valid ? (L"MMF 序列 #" + g_status.mmf_ban_seq) : L"无数据",
            CLR_DANGER
        },
        {
            L"累计拦截 / 放行",
            g_status.valid ? (g_status.npc_blocked_total + L" / " + g_status.npc_allowed_total) : L"—",
            g_status.valid ? (L"连接 活跃 " + g_status.npc_active_conns + L" · 峰值 " + g_status.npc_peak_conns) : L"无数据",
            CLR_PRIMARY
        },
        {
            L"白名单条目",
            g_status.valid ? g_status.whitelist_count : L"—",
            g_status.valid ? (L"日志档位 " + g_status.log_level + L" 档") : L"无数据",
            CLR_SUCCESS
        }
    };

    for (int i = 0; i < 4; ++i) {
        int kx = pad + i * (kpiW + gap);
        RECT kr{kx, topY, kx + kpiW, topY + kpiH};
        FillRoundRect(dc, kr, S(10), CLR_CARD_BG, CLR_CARD_BORDER);

        // Top accent bar
        RECT bar{kr.left + S(14), kr.top + S(12), kr.left + S(18), kr.top + S(26)};
        HBRUSH abr = CreateSolidBrush(kpis[i].accent);
        FillRect(dc, &bar, abr);
        DeleteObject(abr);

        SetBkMode(dc, TRANSPARENT);
        RECT lr{kr.left + S(26), kr.top + S(10), kr.right - S(12), kr.top + S(28)};
        SetTextColor(dc, CLR_TEXT_SECONDARY);
        SelectObject(dc, g_fontSmall);
        DrawTextW(dc, kpis[i].label.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT vr{kr.left + S(16), kr.top + S(32), kr.right - S(12), kr.top + S(66)};
        SetTextColor(dc, kpis[i].accent);
        SelectObject(dc, g_fontKpi);
        DrawTextW(dc, kpis[i].val.c_str(), -1, &vr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        RECT sr{kr.left + S(16), kr.top + S(68), kr.right - S(12), kr.top + S(88)};
        SetTextColor(dc, CLR_TEXT_MUTED);
        SelectObject(dc, g_fontSmall);
        DrawTextW(dc, kpis[i].sub.c_str(), -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // Two detail cards
    int midTop = topY + kpiH + gap;
    int midBot = barY - gap;
    if (midBot > midTop + S(80)) {
        int colW = (W - pad * 2 - gap) / 2;
        RECT leftCard{pad, midTop, pad + colW, midBot};
        RECT rightCard{pad + colW + gap, midTop, W - pad, midBot};

        std::vector<std::pair<std::wstring, std::wstring>> svcRows = {
            {L"运行时长", g_status.valid ? g_status.uptime_str : L"—"},
            {L"NPC 进程 PID", g_status.valid ? g_status.npc_pid : L"—"},
            {L"私有提交内存", g_status.valid ? g_status.private_commit_mib : L"—"},
            {L"锁号保护状态", g_status.valid ? (g_status.lockout_guard_active ? L"已触发保护" : L"未触发") : L"—"},
            {L"保护到期 UTC", g_status.valid ? g_status.lockout_guard_until_utc : L"—"},
            {L"诊断到期 UTC", g_status.valid ? g_status.diag_until_utc : L"—"},
            {L"Slow auth bans", g_status.valid ? g_status.slow_auth_bans : L"\u2014"},
            {L"Slow scan bans", g_status.valid ? g_status.slow_scan_bans : L"\u2014"},
            {L"Distributed bans", g_status.valid ? g_status.dist_scan_bans : L"\u2014"},
            {L"Scan storm", g_status.valid ? g_status.scan_storm : L"\u2014"},
            {L"Watched subnets", g_status.valid ? g_status.watched_subnets : L"\u2014"}
        };
        std::vector<std::pair<std::wstring, std::wstring>> evtRows = {
            {L"事件 131 (连接建立)", g_status.valid ? g_status.events_131_total : L"—"},
            {L"事件 140 (认证失败)", g_status.valid ? g_status.events_140_total : L"—"},
            {L"事件 4740 (账号锁定)", g_status.valid ? g_status.events_4740_total : L"—"},
            {L"事件 4625 (有效用户失败)", g_status.valid ? g_status.events_4625_enabled_user : L"—"},
            {L"歧义匹配跳过", g_status.valid ? g_status.skipped_ambiguous : L"—"},
            {L"降级只读模式", g_status.valid ? (g_status.degraded_read_only ? L"是" : L"否") : L"—"}
        };

        DrawKeyValueRows(dc, leftCard, L"服务运行状态", svcRows);
        DrawKeyValueRows(dc, rightCard, L"RDP 安全事件统计", evtRows);
    }

    // Bottom action bar card
    RECT actionCard{pad, barY, W - pad, H - pad};
    FillRoundRect(dc, actionCard, S(10), CLR_CARD_BG, CLR_CARD_BORDER);
}

static void PaintGenericPage(HDC dc, const RECT& rc, int pageIdx) {
    FillRect(dc, &rc, g_brCanvas);
    const int W = rc.right;
    const int H = rc.bottom;
    const int pad = S(16);
    const int gap = S(14);
    const int barH = S(58);
    const int barY = H - pad - barH;

    if (pageIdx == 1) {
        RECT mainCard{pad, pad, W - pad, barY - pad};
        FillRoundRect(dc, mainCard, S(10), CLR_CARD_BG, CLR_CARD_BORDER);
    } else if (pageIdx == 2 || pageIdx == 3) {
        int colW = (W - pad * 2 - gap) / 2;
        RECT c1{pad, pad, pad + colW, barY - pad};
        RECT c2{pad + colW + gap, pad, W - pad, barY - pad};
        FillRoundRect(dc, c1, S(10), CLR_CARD_BG, CLR_CARD_BORDER);
        FillRoundRect(dc, c2, S(10), CLR_CARD_BG, CLR_CARD_BORDER);

        if (pageIdx == 3) {
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, CLR_TEXT_PRIMARY);
            SelectObject(dc, g_fontBold);
            RECT t1{c1.left + S(16), c1.top + S(12), c1.right - S(16), c1.top + S(34)};
            RECT t2{c2.left + S(16), c2.top + S(12), c2.right - S(16), c2.top + S(34)};
            DrawTextW(dc, L"封禁策略与日志配置", -1, &t1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            DrawTextW(dc, L"保护窗口、DDNS 与微延迟", -1, &t2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }

    RECT actionCard{pad, barY, W - pad, H - pad};
    FillRoundRect(dc, actionCard, S(10), CLR_CARD_BG, CLR_CARD_BORDER);
}

static LRESULT CALLBACK PageProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR uid, DWORD_PTR) {
    const int pageIdx = static_cast<int>(uid);
    switch (m) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(h, &ps);
            RECT rc{};
            GetClientRect(h, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            if (pageIdx == 0) PaintPage0(mem, rc);
            else PaintGenericPage(mem, rc, pageIdx);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(h, &ps);
            return 0;
        }
        case WM_DRAWITEM:
            DrawBtn(reinterpret_cast<const DRAWITEMSTRUCT*>(l));
            return TRUE;
        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(w);
            HWND ctrl = reinterpret_cast<HWND>(l);
            SetBkMode(hdc, TRANSPARENT);
            if (ctrl == g_p2Labels[0] || ctrl == g_p2Labels[1]) {
                SetTextColor(hdc, CLR_TEXT_PRIMARY);
            } else {
                SetTextColor(hdc, CLR_TEXT_SECONDARY);
            }
            return reinterpret_cast<LRESULT>(g_brCard);
        }
        case WM_CTLCOLORBTN: {
            HDC hdc = reinterpret_cast<HDC>(w);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, CLR_TEXT_PRIMARY);
            return reinterpret_cast<LRESULT>(g_brCard);
        }
        case WM_COMMAND:
        case WM_NOTIFY:
            return SendMessageW(GetParent(h), m, w, l);
    }
    return DefSubclassProc(h, m, w, l);
}

// --- Main Window Chrome Painting (Header + Nav Bar + Status Bar) ---
static void PaintMainChrome(HDC dc, const RECT& rc) {
    const int W = rc.right;
    const int H = rc.bottom;
    const int headerH = S(72);
    const int navH = S(44);
    const int statusH = S(32);

    // 1. Dark Navy Header
    RECT hdr{0, 0, W, headerH};
    HBRUSH hbr = CreateSolidBrush(CLR_HEADER_BG);
    FillRect(dc, &hdr, hbr);
    DeleteObject(hbr);

    // Brand emblem (embedded #09-A1 icon)
    if (g_appIcon) {
        DrawIconEx(dc, S(16), S(16), g_appIcon, S(40), S(40), 0, nullptr, DI_NORMAL);
    } else {
        RECT emblem{S(18), S(18), S(54), S(54)};
        FillRoundRect(dc, emblem, S(10), CLR_PRIMARY, CLR_PRIMARY);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        SelectObject(dc, g_fontBold);
        DrawTextW(dc, L"NG", -1, &emblem, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    SetBkMode(dc, TRANSPARENT);

    // Title & Subtitle
    RECT tr{S(66), S(14), W - S(260), S(42)};
    SetTextColor(dc, RGB(248, 250, 252));
    SelectObject(dc, g_fontTitle);
    DrawTextW(dc, L"NPC-Guard 管理控制台", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    RECT sr{S(66), S(42), W - S(260), S(62)};
    SetTextColor(dc, CLR_HEADER_SUB);
    SelectObject(dc, g_fontSub);
    std::wstring sub = g_isElevated
        ? L"RDP 防扫描与自动封禁守护系统  ·  管理员权限"
        : L"RDP 防扫描与自动封禁守护系统  ·  标准权限";
    DrawTextW(dc, sub.c_str(), -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Mode Status Pill on the right
    std::wstring pillText = L"未连接";
    COLORREF pillBg = RGB(127, 29, 29);
    COLORREF pillFg = RGB(254, 202, 202);
    if (g_status.valid) {
        if (g_status.mode == L"enforce") {
            pillText = L"● 拦截模式 (ENFORCE)";
            pillBg = RGB(6, 78, 59);
            pillFg = RGB(167, 243, 208);
        } else {
            pillText = L"● 观察模式 (OBSERVE)";
            pillBg = RGB(120, 53, 15);
            pillFg = RGB(253, 230, 138);
        }
    } else if (g_status.last_error_code == 3) {
        pillText = L"● 权限不足 (Win32 5)";
    }
    RECT pill{W - S(204), S(20), W - S(18), S(52)};
    FillRoundRect(dc, pill, S(16), pillBg, pillBg);
    SetTextColor(dc, pillFg);
    SelectObject(dc, g_fontBold);
    DrawTextW(dc, pillText.c_str(), -1, &pill, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // 2. White Navigation Bar
    RECT nav{0, headerH, W, headerH + navH};
    FillRect(dc, &nav, g_brCard);
    HPEN divPen = CreatePen(PS_SOLID, 1, CLR_DIVIDER);
    HGDIOBJ oldPen = SelectObject(dc, divPen);
    MoveToEx(dc, 0, headerH + navH - 1, nullptr);
    LineTo(dc, W, headerH + navH - 1);
    SelectObject(dc, oldPen);
    DeleteObject(divPen);

    for (int i = 0; i < 4; ++i) {
        const RECT& nr = g_navRects[i];
        bool active = (i == g_activeTab);
        bool hover = (i == g_hoverNav && !active);
        if (hover) {
            RECT hr{nr.left + S(4), nr.top + S(6), nr.right - S(4), nr.bottom - S(6)};
            FillRoundRect(dc, hr, S(6), CLR_CANVAS_BG, CLR_CANVAS_BG);
        }
        SetTextColor(dc, active ? CLR_PRIMARY : (hover ? CLR_TEXT_PRIMARY : CLR_TEXT_SECONDARY));
        SelectObject(dc, active ? g_fontBold : g_fontBody);
        RECT trNav = nr;
        DrawTextW(dc, kNavTitles[i], -1, &trNav, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        if (active) {
            RECT ind{nr.left + S(12), nr.bottom - S(3), nr.right - S(12), nr.bottom};
            HBRUSH ibr = CreateSolidBrush(CLR_PRIMARY);
            FillRect(dc, &ind, ibr);
            DeleteObject(ibr);
        }
    }

    // 3. Bottom Status Bar
    RECT sb{0, H - statusH, W, H};
    HBRUSH sbr = CreateSolidBrush(CLR_STATUS_BG);
    FillRect(dc, &sb, sbr);
    DeleteObject(sbr);

    HPEN sPen = CreatePen(PS_SOLID, 1, CLR_DIVIDER);
    oldPen = SelectObject(dc, sPen);
    MoveToEx(dc, 0, sb.top, nullptr);
    LineTo(dc, W, sb.top);
    SelectObject(dc, oldPen);
    DeleteObject(sPen);

    // Status dot
    COLORREF dotClr = g_statusTone == 0 ? CLR_SUCCESS : (g_statusTone == 1 ? CLR_WARNING : CLR_DANGER);
    HBRUSH dbr = CreateSolidBrush(dotClr);
    HPEN dpen = CreatePen(PS_SOLID, 1, dotClr);
    HGDIOBJ ob = SelectObject(dc, dbr);
    HGDIOBJ op = SelectObject(dc, dpen);
    int cy = (sb.top + sb.bottom) / 2;
    Ellipse(dc, S(16), cy - S(4), S(24), cy + S(4));
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(dpen);
    DeleteObject(dbr);

    RECT stTxt{S(32), sb.top, W - S(16), sb.bottom};
    SetTextColor(dc, g_statusTone == 2 ? CLR_DANGER : CLR_TEXT_SECONDARY);
    SelectObject(dc, g_fontSmall);
    DrawTextW(dc, g_statusText.c_str(), -1, &stTxt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

static void InitUI() {
    g_brCanvas = CreateSolidBrush(CLR_CANVAS_BG);
    g_brCard = CreateSolidBrush(CLR_CARD_BG);

    for (int i = 0; i < 4; ++i) {
        g_pages[i] = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_CLIPCHILDREN,
                                     0, 0, 10, 10, g_win, nullptr, GetModuleHandleW(nullptr), nullptr);
        SetWindowSubclass(g_pages[i], PageProc, static_cast<UINT_PTR>(i), 0);
    }

    // Page 0: Status Overview controls
    g_elevateBtn = MakeButton(g_pages[0], L"以管理员身份重启", ID_ELEVATE, BTN_PRIMARY);
    ShowWindow(g_elevateBtn, SW_HIDE);
    g_p0Btns[0] = MakeButton(g_pages[0], L"立即刷新", ID_REFRESH, BTN_PRIMARY);
    g_autoref = MakeCtrl(g_pages[0], L"BUTTON", L"每 5 秒自动刷新", BS_AUTOCHECKBOX | WS_TABSTOP, ID_AUTO);
    g_p0Btns[1] = MakeButton(g_pages[0], L"切换观察模式", ID_OBSERVE, BTN_WARNING);
    g_p0Btns[2] = MakeButton(g_pages[0], L"切换拦截模式", ID_ENFORCE, BTN_SUCCESS);

    // Page 1: Active Bans
    g_bans = MakeCtrl(g_pages[1], WC_LISTVIEWW, L"",
                      LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP);
    ListView_SetExtendedListViewStyle(g_bans, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    SetWindowTheme(g_bans, L"Explorer", nullptr);
    const wchar_t* cols[7] = {L"IP 地址", L"协议", L"复发等级", L"失败次数", L"封禁时间 (UTC)", L"到期时间 (UTC)", L"类型"};
    for (int i = 0; i < 7; ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT | LVCF_WIDTH;
        c.pszText = const_cast<wchar_t*>(cols[i]);
        c.cx = S(110);
        ListView_InsertColumn(g_bans, i, &c);
    }
    g_p1Btns[0] = MakeButton(g_pages[1], L"解封选中 IP", ID_UNBANSEL, BTN_DANGER);
    g_ipedit = MakeCtrl(g_pages[1], L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, 0, 0, g_fontMono);
    SendMessageW(g_ipedit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"输入要解封的 IPv4 / IPv6 地址"));
    g_p1Btns[1] = MakeButton(g_pages[1], L"手动解封", ID_UNBAN, BTN_SECONDARY);
    g_p1Btns[2] = MakeButton(g_pages[1], L"刷新列表", ID_REFRESH_BANS, BTN_PRIMARY);

    // Page 2: Whitelist
    g_p2Labels[0] = MakeCtrl(g_pages[2], L"STATIC", L"静态白名单 (IP / CIDR)", 0, 0, 0, g_fontBold);
    g_p2Labels[1] = MakeCtrl(g_pages[2], L"STATIC", L"已解析的 DDNS 白名单（只读）", 0, 0, 0, g_fontBold);
    g_statlist = MakeCtrl(g_pages[2], L"LISTBOX", L"", LBS_NOTIFY | WS_BORDER | WS_VSCROLL | WS_TABSTOP, 0, 0, g_fontMono);
    g_ddnslist = MakeCtrl(g_pages[2], L"LISTBOX", L"", WS_BORDER | WS_VSCROLL, 0, 0, g_fontMono);
    g_whiteedit = MakeCtrl(g_pages[2], L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, 0, 0, g_fontMono);
    SendMessageW(g_whiteedit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"输入 IP 或 CIDR，例如 192.168.1.0/24"));
    g_p2Btns[0] = MakeButton(g_pages[2], L"添加 IP/CIDR", ID_ADD, BTN_PRIMARY);
    g_p2Btns[1] = MakeButton(g_pages[2], L"移除选中", ID_REMOVE, BTN_DANGER);

    // Page 3: Rules & Diagnostics
    for (int i = 0; i < 23; ++i) {
        g_fieldLabels[i] = MakeCtrl(g_pages[3], L"STATIC", kConfigLabels[i], 0);
        if ((i == 13 || i == 17)) {
            g_fields[i] = MakeCtrl(g_pages[3], L"BUTTON", L"", BS_AUTOCHECKBOX | WS_TABSTOP);
        } else {
            g_fields[i] = MakeCtrl(g_pages[3], L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, 0, 0, g_fontMono);
        }
    }
    g_p3Btns[0] = MakeButton(g_pages[3], L"保存并应用", ID_SAVE, BTN_PRIMARY);
    g_p3Btns[1] = MakeButton(g_pages[3], L"热重载配置", ID_RELOAD, BTN_SECONDARY);
    g_p3DiagLabel = MakeCtrl(g_pages[3], L"STATIC", L"诊断分钟 (1-120)", SS_RIGHT);
    g_diag = MakeCtrl(g_pages[3], L"EDIT", L"15", WS_BORDER | ES_NUMBER | WS_TABSTOP | ES_CENTER, 0, 0, g_fontMono);
    g_p3Btns[2] = MakeButton(g_pages[3], L"开启 C 档诊断", ID_START, BTN_WARNING);
    g_p3Btns[3] = MakeButton(g_pages[3], L"停止诊断", ID_STOP, BTN_DANGER);

    SelectTab(0);
    LayoutAll();
}

static void DoSmoke() {
    for (const char* cmd : {"status", "bans.list", "whitelist.list", "config.get"}) {
        Reply r = RefreshOne(cmd);
        g_smokeResults.push_back({cmd, r});
        if (!r.ok && g_smokeCode == 0) g_smokeCode = r.code ? r.code : 1;
    }
    SendMessageW(g_win, WM_CLOSE, 0, 0);
}

static int HitTestNav(int x, int y) {
    POINT pt{x, y};
    for (int i = 0; i < 4; ++i) {
        if (PtInRect(&g_navRects[i], pt)) return i;
    }
    return -1;
}

static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_CREATE:
            g_win = h;
            g_dpi = QueryDpi(h);
            RecreateFonts();
            ApplyDarkTitleBar(h);
            InitUI();
            if (g_smoke) PostMessageW(h, WM_APP + 1, 0, 0);
            else RefreshAll();
            return 0;

        case WM_APP + 1:
            DoSmoke();
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mm = reinterpret_cast<MINMAXINFO*>(l);
            mm->ptMinTrackSize.x = S(880);
            mm->ptMinTrackSize.y = S(760);
            return 0;
        }

        case WM_SIZE:
            LayoutAll();
            return 0;

        case WM_DPICHANGED: {
            g_dpi = HIWORD(w);
            RecreateFonts();
            const RECT* suggested = reinterpret_cast<const RECT*>(l);
            SetWindowPos(h, nullptr, suggested->left, suggested->top,
                         suggested->right - suggested->left, suggested->bottom - suggested->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            LayoutAll();
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(h, &ps);
            RECT rc{};
            GetClientRect(h, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            PaintMainChrome(mem, rc);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(h, &ps);
            return 0;
        }

        case WM_MOUSEMOVE: {
            int idx = HitTestNav(static_cast<short>(LOWORD(l)), static_cast<short>(HIWORD(l)));
            if (idx != g_hoverNav) {
                g_hoverNav = idx;
                TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
                TrackMouseEvent(&tme);
                RECT rc{};
                GetClientRect(h, &rc);
                RECT nav{0, S(72), rc.right, S(72 + 44)};
                InvalidateRect(h, &nav, FALSE);
            }
            return 0;
        }

        case WM_MOUSELEAVE:
            if (g_hoverNav != -1) {
                g_hoverNav = -1;
                RECT rc{};
                GetClientRect(h, &rc);
                RECT nav{0, S(72), rc.right, S(72 + 44)};
                InvalidateRect(h, &nav, FALSE);
            }
            return 0;

        case WM_SETCURSOR:
            if (LOWORD(l) == HTCLIENT) {
                POINT pt{};
                GetCursorPos(&pt);
                ScreenToClient(h, &pt);
                if (HitTestNav(pt.x, pt.y) >= 0) {
                    SetCursor(LoadCursorW(nullptr, IDC_HAND));
                    return TRUE;
                }
            }
            break;

        case WM_LBUTTONDOWN: {
            int idx = HitTestNav(static_cast<short>(LOWORD(l)), static_cast<short>(HIWORD(l)));
            if (idx >= 0) SelectTab(idx);
            return 0;
        }

        case WM_TIMER:
            if (w == 1) RefreshOne("status");
            return 0;

        case WM_COMMAND:
            switch (LOWORD(w)) {
                case ID_REFRESH:
                    RefreshAll();
                    break;
                case ID_REFRESH_BANS:
                    RefreshOne("bans.list");
                    break;
                case ID_ELEVATE:
                    if (RelaunchElevated(SW_SHOWNORMAL)) {
                        DestroyWindow(h);
                    } else {
                        Reply r;
                        r.code = 3;
                        r.error = "UAC elevation cancelled or failed";
                        SetNote("elevate", r);
                    }
                    break;
                case ID_AUTO:
                    if (SendMessageW(g_autoref, BM_GETCHECK, 0, 0) == BST_CHECKED) SetTimer(h, 1, 5000, nullptr);
                    else KillTimer(h, 1);
                    break;
                case ID_OBSERVE:
                    PerformAction("mode", ArgJson("mode", L"observe"), "status");
                    break;
                case ID_ENFORCE:
                    if (MessageBoxW(h, L"确定切换到拦截模式？此操作会启用实际封禁拦截。",
                                    L"确认切换模式", MB_YESNO | MB_ICONWARNING) == IDYES) {
                        PerformAction("mode", ArgJson("mode", L"enforce"), "status");
                    }
                    break;
                case ID_UNBANSEL: {
                    int i = ListView_GetNextItem(g_bans, -1, LVNI_SELECTED);
                    if (i >= 0) {
                        wchar_t b[256]{};
                        ListView_GetItemText(g_bans, i, 0, b, 256);
                        PerformAction("unban", ArgJson("ip", b), "bans.list");
                        RefreshOne("status");
                    }
                    break;
                }
                case ID_UNBAN:
                    PerformAction("unban", ArgJson("ip", TextOf(g_ipedit)), "bans.list");
                    RefreshOne("status");
                    break;
                case ID_ADD:
                    PerformAction("whitelist.add", ArgJson("entry", TextOf(g_whiteedit)), "whitelist.list");
                    RefreshOne("status");
                    break;
                case ID_REMOVE: {
                    LRESULT i = SendMessageW(g_statlist, LB_GETCURSEL, 0, 0);
                    if (i != LB_ERR) {
                        LRESULT n = SendMessageW(g_statlist, LB_GETTEXTLEN, static_cast<WPARAM>(i), 0);
                        if (n != LB_ERR) {
                            std::wstring v(static_cast<size_t>(n) + 1, L'\0');
                            SendMessageW(g_statlist, LB_GETTEXT, static_cast<WPARAM>(i),
                                         reinterpret_cast<LPARAM>(v.data()));
                            v.resize(static_cast<size_t>(n));
                            PerformAction("whitelist.remove", ArgJson("entry", v), "whitelist.list");
                            RefreshOne("status");
                        }
                    }
                    break;
                }
                case ID_SAVE: {
                    auto a = BuildConfigArgs();
                    if (a.empty()) {
                        Reply r;
                        r.code = 2;
                        r.error = "数值项必须为非负整数";
                        SetNote("config.update", r);
                    } else {
                        PerformAction("config.update", a, "config.get");
                    }
                    break;
                }
                case ID_RELOAD:
                    PerformAction("config.reload", "{}", "config.get");
                    break;
                case ID_START: {
                    auto s = TextOf(g_diag);
                    if (s.empty() || s.find_first_not_of(L"0123456789") != std::wstring::npos ||
                        _wtoi(s.c_str()) < 1 || _wtoi(s.c_str()) > 120) {
                        Reply r;
                        r.code = 2;
                        r.error = "诊断时长必须为 1–120 分钟";
                        SetNote("diag.start", r);
                    } else {
                        PerformAction("diag.start", "{\"minutes\":" + narrow(s) + "}", "status");
                    }
                    break;
                }
                case ID_STOP:
                    PerformAction("diag.stop", "{}", "status");
                    break;
            }
            return 0;

        case WM_CLOSE:
            KillTimer(h, 1);
            DestroyWindow(h);
            return 0;

        case WM_DESTROY:
            if (g_brCanvas) { DeleteObject(g_brCanvas); g_brCanvas = nullptr; }
            if (g_brCard) { DeleteObject(g_brCard); g_brCard = nullptr; }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    wchar_t env[1024]{};
    DWORD envLen = GetEnvironmentVariableW(L"NPC_GUARD_PIPE_SUFFIX", env, 1024);
    if (envLen && envLen < 1024) g_suffix = env;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--pipe-suffix" && i + 1 < argc) g_suffix = argv[++i];
        else if (a == L"--smoke-test") g_smoke = true;
        else if (a == L"--smoke-out" && i + 1 < argc) g_smokeout = argv[++i];
        else if (a == L"--no-elevate") g_noElevate = true;
        else { LocalFree(argv); return 2; }
    }
    LocalFree(argv);

    g_isElevated = CheckIsElevated();

    // Auto-elevate on normal production launch so pipe connection succeeds without Win32 5
    if (!g_smoke && g_suffix.empty() && !g_isElevated && !g_noElevate) {
        if (RelaunchElevated(show)) {
            return 0;
        }
    }

    if (!g_smoke) {
        if (HWND existing = FindWindowW(L"NpcGuardUI", nullptr)) {
            if (IsIconic(existing)) ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
            return 0;
        }
    }

    INITCOMMONCONTROLSEX ic{sizeof(ic), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&ic);

    g_appIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(1), IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR));
    g_appIconSm = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));

    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = MainProc;
    wc.hInstance = instance;
    wc.lpszClassName = L"NpcGuardUI";
    wc.hIcon = g_appIcon;
    wc.hIconSm = g_appIconSm;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);

    UINT initDpi = QueryDpi(nullptr);
    int winW = MulDiv(960, static_cast<int>(initDpi), 96);
    int winH = MulDiv(760, static_cast<int>(initDpi), 96);

    g_win = CreateWindowExW(
        0, wc.lpszClassName, L"NPC-Guard 管理控制台",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, winW, winH,
        nullptr, nullptr, instance, nullptr);
    if (!g_win) return 1;

    ShowWindow(g_win, show);
    UpdateWindow(g_win);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_win, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    auto killFont = [](HFONT& f) { if (f) { DeleteObject(f); f = nullptr; } };
    killFont(g_fontBody);
    killFont(g_fontBold);
    killFont(g_fontTitle);
    killFont(g_fontSub);
    killFont(g_fontKpi);
    killFont(g_fontSmall);
    killFont(g_fontMono);
    if (g_appIcon) { DestroyIcon(g_appIcon); g_appIcon = nullptr; }
    if (g_appIconSm) { DestroyIcon(g_appIconSm); g_appIconSm = nullptr; }

    if (g_smoke && !g_smokeout.empty()) {
        std::string out = "{\"requests\":{";
        bool first = true;
        for (const auto& x : g_smokeResults) {
            if (!first) out += ',';
            first = false;
            out += Json::quote(x.first) + ":{\"ok\":" + (x.second.ok ? "true" : "false") +
                   ",\"code\":" + std::to_string(x.second.code) +
                   ",\"error\":" + Json::quote(x.second.error) + "}";
        }
        out += "},\"exit_code\":" + std::to_string(g_smokeCode) + "}\n";
        HANDLE f = CreateFileW(g_smokeout.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) return g_smokeCode ? g_smokeCode : 1;
        DWORD written = 0;
        BOOL ok = WriteFile(f, out.data(), static_cast<DWORD>(out.size()), &written, nullptr);
        CloseHandle(f);
        if (!ok || written != out.size()) return g_smokeCode ? g_smokeCode : 1;
    }
    return g_smoke ? g_smokeCode : 0;
}
