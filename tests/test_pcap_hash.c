/**
 * @file test_pcap_hash.c
 * @brief White-box test of the pcap backend's symmetric flow hash (the
 *        emulation of PACKET_FANOUT_HASH). Includes pcapBackend.c directly to
 *        reach the static flow_hash(); built with ASan/UBSan so any read past
 *        `len` fails the test.
 */
#include "../core/pcapBackend.c"

volatile sig_atomic_t keep_running = 1;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static uint32_t rng_state = 12345;
static uint32_t rnd(void) { rng_state = rng_state * 1664525u + 1013904223u; return rng_state >> 8; }

/* heap copy of exactly len bytes so ASan sees any over-read */
static uint64_t hash_exact(const uint8_t* f, uint32_t len) {
    uint8_t* c = malloc(len ? len : 1);
    memcpy(c, f, len);
    uint64_t h = flow_hash(c, len);
    free(c);
    return h;
}

static uint32_t v4(uint8_t* f, int proto, uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, int vlan) {
    memset(f, 0, 200);
    uint32_t off = 14;
    if (vlan) { f[12] = 0x81; f[13] = 0x00; f[14] = 0; f[15] = 5; f[16] = 0x08; f[17] = 0x00; off = 18; }
    else { f[12] = 0x08; f[13] = 0x00; }
    uint8_t* ip = f + off;
    ip[0] = 0x45; ip[9] = (uint8_t)proto;
    for (int i = 0; i < 4; i++) { ip[12 + i] = sip >> (24 - 8 * i); ip[16 + i] = dip >> (24 - 8 * i); }
    ip[20] = sp >> 8; ip[21] = sp; ip[22] = dp >> 8; ip[23] = dp;
    return off + 40;
}

static void test_symmetry(void) {
    uint8_t a[200], b[200];
    int protos[] = { 6, 17, 132, 1 };
    for (int pi = 0; pi < 4; pi++)
        for (int vlan = 0; vlan < 2; vlan++)
            for (int t = 0; t < 500; t++) {
                uint32_t s = rnd() * 2654435761u, d = rnd() * 40503u + 7;
                uint16_t sp = (uint16_t)rnd(), dp = (uint16_t)rnd();
                uint32_t la = v4(a, protos[pi], s, d, sp, dp, vlan);
                uint32_t lb = v4(b, protos[pi], d, s, dp, sp, vlan);
                CHECK(hash_exact(a, la) == hash_exact(b, lb));
            }
    /* IPv6 */
    for (int t = 0; t < 300; t++) {
        memset(a, 0, 200); memset(b, 0, 200);
        a[12] = b[12] = 0x86; a[13] = b[13] = 0xdd;
        a[14] = b[14] = 0x60; a[20] = b[20] = 6;
        for (int i = 0; i < 16; i++) { uint8_t x = (uint8_t)rnd(), y = (uint8_t)rnd();
            a[22 + i] = x; b[38 + i] = x; a[38 + i] = y; b[22 + i] = y; }
        uint16_t sp = (uint16_t)rnd(), dp = (uint16_t)rnd();
        a[54] = sp >> 8; a[55] = sp; a[56] = dp >> 8; a[57] = dp;
        b[54] = dp >> 8; b[55] = dp; b[56] = sp >> 8; b[57] = sp;
        CHECK(hash_exact(a, 100) == hash_exact(b, 100));
    }
    /* distinct flows should (nearly always) differ */
    uint32_t la = v4(a, 6, 1, 2, 3, 4, 0), lb = v4(b, 6, 1, 2, 3, 5, 0);
    CHECK(hash_exact(a, la) != hash_exact(b, lb));
    lb = v4(b, 17, 1, 2, 3, 4, 0);
    CHECK(hash_exact(a, la) != hash_exact(b, lb));
}

static void test_distribution(void) {
    uint8_t f[200];
    for (unsigned nw = 2; nw <= 8; nw *= 2) {
        size_t cnt[8] = {0};
        const int N = 40000;
        for (int i = 0; i < N; i++) {
            uint32_t l = v4(f, 6, 0x0a000000u + (uint32_t)i, 0xc0a80001u, (uint16_t)(1024 + i % 5000), 443, 0);
            cnt[hash_exact(f, l) % nw]++;
        }
        for (unsigned w = 0; w < nw; w++) {
            double share = (double)cnt[w] / N * nw;   /* 1.0 == perfectly even */
            if (share < 0.9 || share > 1.1) fprintf(stderr, "  nw=%u worker %u share %.3f\n", nw, w, share);
            CHECK(share > 0.9 && share < 1.1);
        }
    }
}

static void test_truncated_never_overreads(void) {
    uint8_t f[200];
    for (int proto = 0; proto < 3; proto++) {
        uint32_t l = v4(f, proto == 0 ? 6 : proto == 1 ? 17 : 1, 1, 2, 3, 4, proto == 2);
        for (uint32_t len = 0; len <= l + 4 && len <= 200; len++) (void)hash_exact(f, len);
    }
    /* garbage frames of random length, including IHL tricks and VLAN stacks */
    for (int t = 0; t < 20000; t++) {
        uint32_t len = rnd() % 120;
        for (uint32_t i = 0; i < len; i++) f[i] = (uint8_t)rnd();
        if (len > 13 && (t & 1)) { f[12] = 0x08; f[13] = 0x00; }
        if (len > 13 && (t & 2)) { f[12] = 0x81; f[13] = 0x00; }
        if (len > 13 && (t & 4)) { f[12] = 0x86; f[13] = 0xdd; }
        (void)hash_exact(f, len);
    }
}

int main(void) {
    test_symmetry();
    test_distribution();
    test_truncated_never_overreads();
    if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
    printf("test_pcap_hash: all ok\n");
    return 0;
}
