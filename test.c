#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "diagnosis.h"
static void check(int i, int state, int https, int other, const char *expected) {
    Scan s = {0};
    for (int j = 0; j < COUNT; j++)
        s.rows[j].state = PASS;
    s.rows[i].state = state;
    s.rows[HTTPS].state = https;
    s.alternate = other;
    Advice a = diagnose(&s);
    assert(strstr(a.title, expected) && strlen(a.tip) > 15);
    puts(a.title);
}
int main(void) {
    check(WIFI, PASS, PASS, 0, "looks good");
    check(WIFI, FAIL, PASS, 1, "adapter");
    check(ADDRESS, WARN, FAIL, 0, "addressing");
    check(WIFI, PASS, PASS, 1, "active");
    check(PORTAL, WARN, FAIL, 0, "sign-in");
    check(PORTAL, WARN, PASS, 0, "access works");
    check(DNS, FAIL, FAIL, 0, "lookup");
    check(DNS, FAIL, PASS, 0, "access works");
    check(HTTPS, FAIL, FAIL, 0, "Secure web check");
    check(SIGNAL, WARN, PASS, 0, "Weak");
    check(SIGNAL, SKIP, PASS, 0, "looks good");
    check(ROUTER, WARN, PASS, 0, "router replies");
    check(ROUTER, SKIP, PASS, 0, "access works");
    return 0;
}
