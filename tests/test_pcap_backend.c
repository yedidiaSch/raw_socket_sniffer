/**
 * @file test_pcap_backend.c
 * @brief Capture-backend registry + pcap backend tests (offline, ASan/UBSan).
 *
 * Writes small pcap files to a temp dir and checks exact packet/byte counts in
 * CaptureResult, that malformed files are rejected cleanly (no crash, no OOB
 * read - ASan would catch one), and the backend registry.
 */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "captureBackend.h"

volatile sig_atomic_t keep_running = 1; // referenced by the capture loop

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static char g_dir[256];

/* ---- tiny pcap writer ------------------------------------------------- */
typedef struct { uint8_t* d; size_t n, cap; } Buf;

static void put(Buf* b, const void* p, size_t n) {
    if (b->n + n > b->cap) { b->cap = (b->n + n) * 2 + 64; b->d = realloc(b->d, b->cap); }
    memcpy(b->d + b->n, p, n);
    b->n += n;
}
static void put16(Buf* b, uint16_t v, int be) { uint8_t t[2] = { be ? v >> 8 : v, be ? v : v >> 8 }; put(b, t, 2); }
static void put32(Buf* b, uint32_t v, int be) {
    uint8_t t[4];
    for (int i = 0; i < 4; i++) t[i] = be ? (uint8_t)(v >> (24 - 8 * i)) : (uint8_t)(v >> (8 * i));
    put(b, t, 4);
}
static void put_hdr(Buf* b, uint32_t magic_le_value, int be, uint32_t linktype) {
    put32(b, magic_le_value, be);
    put16(b, 2, be); put16(b, 4, be);
    put32(b, 0, be); put32(b, 0, be); put32(b, 65535, be); put32(b, linktype, be);
}
/* Ethernet + IPv4 + UDP frame of total length `len` (>= 42) */
static size_t make_frame(uint8_t* f, size_t len, uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp) {
    memset(f, 0, len);
    memset(f, 0xaa, 6); memset(f + 6, 0xbb, 6); f[12] = 0x08; f[13] = 0x00;
    uint8_t* ip = f + 14;
    ip[0] = 0x45; ip[2] = (len - 14) >> 8; ip[3] = (len - 14) & 0xff;
    ip[8] = 64; ip[9] = 17;
    memcpy(ip + 12, &sip, 4); memcpy(ip + 16, &dip, 4);
    uint8_t* u = ip + 20;
    u[0] = sp >> 8; u[1] = sp & 0xff; u[2] = dp >> 8; u[3] = dp & 0xff;
    u[4] = (len - 34) >> 8; u[5] = (len - 34) & 0xff;
    return len;
}
static void put_rec(Buf* b, const uint8_t* f, uint32_t caplen, uint32_t origlen, int be, uint32_t ts_frac) {
    put32(b, 1000, be); put32(b, ts_frac, be); put32(b, caplen, be); put32(b, origlen, be);
    put(b, f, caplen);
}
static char* write_file(const char* name, const Buf* b) {
    static char path[8][320];
    static int idx = 0;
    char* p = path[idx++ % 8];
    snprintf(p, 320, "%s/%s", g_dir, name);
    FILE* fp = fopen(p, "wb");
    if (!fp) { perror("fopen"); exit(2); }
    if (b->n) fwrite(b->d, 1, b->n, fp);
    fclose(fp);
    return p;
}

/* N packets: flows distinct flows, each flow has both directions alternating. */
static void build_flows(Buf* b, int be, uint32_t magic, int npk, int nflows, size_t len, uint64_t* bytes) {
    put_hdr(b, magic, be, 1);
    uint8_t f[1600];
    *bytes = 0;
    for (int i = 0; i < npk; i++) {
        uint32_t fl = (uint32_t)(i / 2) % nflows;
        uint32_t a = 0x0a000001u + fl, c = 0x0a010001u + fl;
        if (i & 1) make_frame(f, len, c, a, 80, (uint16_t)(1000 + fl));
        else       make_frame(f, len, a, c, (uint16_t)(1000 + fl), 80);
        put_rec(b, f, len, len, be, i);
        *bytes += len;
    }
}

/* ---- running ----------------------------------------------------------- */
static int run_pcap(const char* path, unsigned workers, unsigned loops, CaptureResult* r) {
    const CaptureBackend* be = capture_backend_find("pcap");
    if (!be) return -2;
    CaptureConfig cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pcap_path = path;
    cfg.n_workers = workers;
    cfg.pcap_loops = loops;
    cfg.managed = 1;
    memset(r, 0, sizeof *r);
    return be->run(&cfg, r);
}

static void expect_counts(const char* path, unsigned w, unsigned loops, uint64_t pk, uint64_t by) {
    CaptureResult r;
    int rc = run_pcap(path, w, loops, &r);
    CHECK(rc == 0);
    CHECK(r.pkts == pk * (loops ? loops : 1));
    CHECK(r.bytes == by * (loops ? loops : 1));
    CHECK(r.kernel_pkts == 0 && r.kernel_drops == 0);
    CHECK(r.elapsed_s > 0);
    if (r.pkts != pk * (loops ? loops : 1) || r.bytes != by * (loops ? loops : 1))
        fprintf(stderr, "  got pkts=%llu bytes=%llu (workers=%u loops=%u)\n",
                (unsigned long long)r.pkts, (unsigned long long)r.bytes, w, loops);
}

static void test_registry(void) {
    const char* names[] = { "mmap_v3", "recvfrom", "recvmmsg", "pcap" };
    for (int i = 0; i < 4; i++) {
        const CaptureBackend* b = capture_backend_find(names[i]);
        CHECK(b != NULL);
        if (b) { CHECK(strcmp(b->name, names[i]) == 0); CHECK(b->run != NULL); CHECK(b->description != NULL); }
    }
    const CaptureBackend* p = capture_backend_find("pcap");
    CHECK(p && p->needs_root == 0);
    CHECK(capture_backend_find("nope") == NULL);
    CHECK(capture_backend_find("") == NULL);
    CHECK(capture_backend_find("PCAP") == NULL);
    CHECK(capture_backend_find(NULL) == NULL);

    char* mem = NULL; size_t sz = 0;
    FILE* f = open_memstream(&mem, &sz);
    capture_backend_list(f);
    fclose(f);
    for (int i = 0; i < 4; i++) CHECK(mem && strstr(mem, names[i]));
    free(mem);
}

static void test_counts(void) {
    Buf b = {0};
    uint64_t by;
    build_flows(&b, 0, 0xa1b2c3d4u, 1, 1, 64, &by);
    expect_counts(write_file("one.pcap", &b), 1, 1, 1, by);
    free(b.d); b = (Buf){0};

    build_flows(&b, 0, 0xa1b2c3d4u, 1000, 37, 100, &by);
    char* p = write_file("n.pcap", &b);
    expect_counts(p, 1, 1, 1000, by);
    expect_counts(p, 2, 1, 1000, by);
    expect_counts(p, 4, 1, 1000, by);
    expect_counts(p, 3, 1, 1000, by);
    expect_counts(p, 1, 3, 1000, by);
    expect_counts(p, 4, 5, 1000, by);
    expect_counts(p, 8, 2, 1000, by);
    expect_counts(p, 4, 0, 1000, by);   /* loops==0 treated as default 1 */
    free(b.d); b = (Buf){0};

    /* mixed sizes incl. min-size frames */
    put_hdr(&b, 0xa1b2c3d4u, 0, 1);
    uint8_t f[1600]; uint64_t tot = 0; size_t sizes[] = { 42, 60, 64, 128, 512, 1500, 1514 };
    for (int i = 0; i < 70; i++) {
        size_t L = sizes[i % 7];
        make_frame(f, L, 0x0a000001u + i, 0x0a000002u, 1234, 53);
        put_rec(&b, f, L, L, 0, 0);
        tot += L;
    }
    expect_counts(write_file("mixed.pcap", &b), 4, 2, 70, tot);
    free(b.d); b = (Buf){0};
}

static void test_formats_accepted(void) {
    Buf b = {0}; uint64_t by;
    /* nanosecond little-endian */
    build_flows(&b, 0, 0xa1b23c4du, 50, 5, 90, &by);
    expect_counts(write_file("nsec.pcap", &b), 2, 1, 50, by);
    free(b.d); b = (Buf){0};
    /* big-endian microsecond (writer emits magic big-endian) */
    build_flows(&b, 1, 0xa1b2c3d4u, 50, 5, 90, &by);
    expect_counts(write_file("be.pcap", &b), 2, 1, 50, by);
    free(b.d); b = (Buf){0};
    /* big-endian nanosecond */
    build_flows(&b, 1, 0xa1b23c4du, 50, 5, 90, &by);
    expect_counts(write_file("be_ns.pcap", &b), 1, 1, 50, by);
    free(b.d); b = (Buf){0};
    /* header only: valid, zero packets */
    put_hdr(&b, 0xa1b2c3d4u, 0, 1);
    CaptureResult r;
    int rc = run_pcap(write_file("hdr_only.pcap", &b), 2, 1, &r);
    if (rc == 0) CHECK(r.pkts == 0 && r.bytes == 0); /* either rejection or 0 pkts is tolerable, never a crash */
    free(b.d); b = (Buf){0};
}

static void expect_reject(const char* what, const Buf* b) {
    CaptureResult r;
    int rc = run_pcap(write_file("bad.pcap", b), 2, 1, &r);
    if (rc != -1) fprintf(stderr, "  [%s] expected -1, got %d (pkts=%llu)\n", what, rc, (unsigned long long)r.pkts);
    CHECK(rc == -1);
}

/* Truncated/corrupt record data: either rejected (-1) or the valid prefix is replayed - but never more
 * than the packets that really are intact, and never an out-of-bounds read (ASan). */
static void expect_prefix(const char* what, const Buf* b, uint64_t valid_pkts, uint64_t valid_bytes) {
    CaptureResult r;
    int rc = run_pcap(write_file("bad.pcap", b), 2, 1, &r);
    if (rc == 0) {
        if (r.pkts != valid_pkts || r.bytes != valid_bytes)
            fprintf(stderr, "  [%s] pkts=%llu bytes=%llu expected %llu/%llu\n", what, (unsigned long long)r.pkts,
                    (unsigned long long)r.bytes, (unsigned long long)valid_pkts, (unsigned long long)valid_bytes);
        CHECK(r.pkts == valid_pkts && r.bytes == valid_bytes);
    } else {
        CHECK(rc == -1);
    }
}

static void test_malformed(void) {
    Buf b = {0}; uint8_t f[200]; make_frame(f, 100, 1, 2, 3, 4);

    expect_reject("empty file", &b);

    put(&b, "\x01\x02", 2); expect_reject("2-byte file", &b); b.n = 0;

    put_hdr(&b, 0xdeadbeefu, 0, 1); put_rec(&b, f, 100, 100, 0, 0);
    expect_reject("bad magic", &b); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 113); put_rec(&b, f, 100, 100, 0, 0);
    expect_reject("linktype 113 (SLL)", &b); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 105); put_rec(&b, f, 100, 100, 0, 0);
    expect_reject("linktype 105 (802.11)", &b); b.n = 0;

    // radiotap (127) is the monitor path: run_pcap asks for managed mode, which must refuse it
    put_hdr(&b, 0xa1b2c3d4u, 0, 127); put_rec(&b, f, 100, 100, 0, 0);
    expect_reject("linktype 127 (radiotap) in managed mode", &b);
    CHECK(pcap_file_linktype(write_file("rt.pcap", &b)) == 127);
    b.n = 0;
    put_hdr(&b, 0xa1b2c3d4u, 1, 127);
    CHECK(pcap_file_linktype(write_file("rt_be.pcap", &b)) == 127);   // big-endian header
    b.n = 0;
    CHECK(pcap_file_linktype("/nonexistent/x.pcap") == -1);
    put(&b, "\x01\x02", 2);
    CHECK(pcap_file_linktype(write_file("short.pcap", &b)) == -1);
    b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put(&b, "\0\0\0\0\0\0\0\0\0\0", 10);
    expect_prefix("truncated record header", &b, 0, 0); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put32(&b, 1, 0); put32(&b, 1, 0); put32(&b, 100, 0); put32(&b, 100, 0);
    put(&b, f, 40);
    expect_prefix("caplen > remaining bytes", &b, 0, 0); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put32(&b, 1, 0); put32(&b, 1, 0); put32(&b, 100, 0); put32(&b, 100, 0);
    expect_prefix("record header but no data", &b, 0, 0); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put32(&b, 1, 0); put32(&b, 1, 0); put32(&b, 0xffffffffu, 0); put32(&b, 0xffffffffu, 0);
    put(&b, f, 100);
    expect_prefix("caplen 0xffffffff", &b, 0, 0); b.n = 0;

    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put32(&b, 1, 0); put32(&b, 1, 0); put32(&b, 0x7fffffffu, 0); put32(&b, 0x7fffffffu, 0);
    put(&b, f, 100);
    expect_prefix("caplen 2^31-1", &b, 0, 0); b.n = 0;

    /* valid first record, truncated second one */
    put_hdr(&b, 0xa1b2c3d4u, 0, 1); put_rec(&b, f, 100, 100, 0, 0);
    put32(&b, 1, 0); put32(&b, 1, 0); put32(&b, 100, 0); put32(&b, 100, 0); put(&b, f, 10);
    expect_prefix("second record truncated", &b, 1, 100); b.n = 0;

    /* header truncated mid-way */
    put_hdr(&b, 0xa1b2c3d4u, 0, 1); b.n = 20;
    expect_reject("truncated global header", &b);
    free(b.d);

    /* nonexistent file / NULL path / zero workers */
    CaptureResult r;
    CHECK(run_pcap("/nonexistent/dir/x.pcap", 1, 1, &r) == -1);
    CHECK(run_pcap(NULL, 1, 1, &r) == -1);
    Buf g = {0}; uint64_t by;
    build_flows(&g, 0, 0xa1b2c3d4u, 4, 2, 64, &by);
    int rc = run_pcap(write_file("ok.pcap", &g), 0, 1, &r);
    CHECK(rc == -1 || (rc == 0 && r.pkts == 4)); /* 0 workers: reject or clamp, never crash */
    free(g.d);
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/sniffer_pcapbe_%d", (int)getpid());
    char cmd[300]; snprintf(cmd, sizeof cmd, "mkdir -p %s", g_dir);
    if (system(cmd) != 0) return 2;

    test_registry();
    test_counts();
    test_formats_accepted();
    test_malformed();

    snprintf(cmd, sizeof cmd, "rm -rf %s", g_dir);
    if (system(cmd) != 0) fprintf(stderr, "cleanup failed\n");
    if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
    printf("test_pcap_backend: all ok\n");
    return 0;
}
