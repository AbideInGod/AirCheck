enum { WIFI, SIGNAL, ADDRESS, ROUTER, DNS, PORTAL, HTTPS, COUNT };
enum { SKIP, PASS, WARN, FAIL };
typedef struct {
    int state;
    char detail[128];
} Row;
typedef struct {
    Row rows[COUNT];
    int alternate;
    char time[40];
} Scan;
typedef struct {
    const char *title, *tip;
} Advice;
static Advice diagnose(const Scan *s) {
    const Row *r = s->rows;
    if (r[WIFI].state != PASS)
        return (Advice){"Check your Wi-Fi adapter",
                        "Open Windows Wi-Fi settings. Check airplane mode, then select your "
                        "network. If Wi-Fi is missing, check Device Manager."};
    if (r[ADDRESS].state != PASS)
        return (Advice){"Check local addressing",
                        "Reconnect to Wi-Fi. If other devices also lack internet, ask the network "
                        "owner to check the router and DHCP. IPv6-only networks may be fine."};
    if (s->alternate)
        return (Advice){"Check which connection is active",
                        "Windows may be using another connection for internet traffic. Check "
                        "Ethernet and VPN status before interpreting the web results."};
    if (r[PORTAL].state == WARN && r[HTTPS].state != PASS)
        return (Advice){"A network sign-in may be needed",
                        "Check for a Windows network sign-in prompt. Confirm the network with its "
                        "owner before entering details. A web filter can also cause this result."};
    if (r[DNS].state != PASS && r[HTTPS].state != PASS)
        return (Advice){"Name lookup failed",
                        "Reconnect and try another website. If other devices work, check your "
                        "Windows DNS settings with the network owner."};
    if (r[HTTPS].state != PASS)
        return (Advice){"Secure web check failed",
                        "Try a second secure site and check your PC clock. A proxy, web filter or "
                        "site outage can affect this test. Ask IT if it persists."};
    if (r[SIGNAL].state == WARN)
        return (Advice){"Weak Wi-Fi signal", "Move closer to the access point and run the check "
                                             "again. Compare the signal and router replies."};
    if (r[ROUTER].state == WARN)
        return (Advice){"Web access works. Check router replies",
                        "Some routers limit or ignore ping. Repeat near the router if you notice "
                        "dropouts. A missed reply alone does not prove a fault."};
    if (r[PORTAL].state != PASS || r[DNS].state != PASS || r[ROUTER].state != PASS)
        return (Advice){"Secure web access works",
                        "One or more checks were inconclusive. A network policy or a single "
                        "unavailable test site can explain this."};
    return (Advice){"Connection looks good",
                    "The local and web checks passed. If you notice intermittent issues, run "
                    "another check during a dropout."};
}
