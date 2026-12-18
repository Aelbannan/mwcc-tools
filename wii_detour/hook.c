/*
 * In-process x86 detour hook payload for MWCC Wii/1.1, Wii/1.0a, and GC/3.0a5.2.
 *
 * Compiled as freestanding 32-bit x86 ELF (-ffreestanding -fno-builtin -fno-pic)
 * and linked into an appended RWX `.hook` section by patch_pe.py.
 *
 * Emits mwcc-tools compatible trace lines (`ra.before`, `ra.graph`, `ra.node`,
 * `ra.order`, `ra.select`, `ra.after`) plus `mw.pool` and `mw.mangle` records
 * to the path in `MWCC_ORACLE_TRACE_FILE` (appending, matching mwcc-tools).
 * When `MWCC_ORACLE_TRACE_FILE` is unset, hooks are a fast pass-through.
 */

#include <stdint.h>

typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int32_t BOOL;

typedef char *(__attribute__((stdcall)) * FnGetEnvironmentStrings)(void);
typedef BOOL(__attribute__((stdcall)) * FnFreeEnvironmentStringsA)(char *);
typedef HANDLE(__attribute__((stdcall)) * FnCreateFileA)(
    const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL(__attribute__((stdcall)) * FnWriteFile)(
    HANDLE, const void *, DWORD, DWORD *, void *);
typedef DWORD(__attribute__((stdcall)) * FnSetFilePointer)(
    HANDLE, int32_t, int32_t *, DWORD);
typedef BOOL(__attribute__((stdcall)) * FnCloseHandle)(HANDLE);
typedef HANDLE(__attribute__((stdcall)) * FnGetStdHandle)(DWORD);

typedef void(__attribute__((cdecl)) * FnOuterDriver)(void *func_obj);
typedef int32_t(__attribute__((cdecl)) * FnSelectColors)(void *stack_head);
typedef void *(__attribute__((cdecl)) * FnMangle)(void *obj);
typedef void(__attribute__((cdecl)) * FnStackFrame)(void);
typedef void(__attribute__((cdecl)) * FnScheduleBlock)(void *block);
typedef uint32_t(__attribute__((cdecl)) * FnInlineCan)(
    uint32_t a0, void *call_node, void *out_flag,
    uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6);
typedef int32_t(__attribute__((cdecl)) * FnInlineCost)(
    void *info, int32_t running, int32_t depth);

/* Filled in by patch_pe.py for the specific compiler binary. */
struct HookConfig {
    uint32_t magic; /* 0x4B4F4F48 'HOOK' */
    uint32_t compiler_id; /* 1=Wii/1.1, 2=Wii/1.0a, 3=GC/3.0a5.2 */
    /* KERNEL32 IAT slot addresses (each points to a function pointer). */
    uint32_t iat_get_env_strings;
    uint32_t iat_free_env_strings;
    uint32_t iat_create_file;
    uint32_t iat_write_file;
    uint32_t iat_set_file_ptr;
    uint32_t iat_close_handle;
    uint32_t iat_get_std_handle;
    /* Original compiler function addresses. */
    uint32_t orig_outer_driver;
    uint32_t orig_select_colors;
    uint32_t orig_mangle_34;
    uint32_t orig_mangle_0;
    uint32_t orig_stack_frame;
    uint32_t orig_schedule_block;
    uint32_t orig_inline_can;
    uint32_t orig_inline_cost;
    /* Regalloc global addresses. */
    uint32_t addr_active_class;
    uint32_t addr_class_bounds;
    uint32_t addr_nextvirt;
    uint32_t addr_ig_nodes;
    uint32_t addr_coalesce_parent;
    uint32_t addr_use_bytes;
    uint32_t addr_vol_table;
    uint32_t addr_vol_count;
    uint32_t addr_claim_table;
    uint32_t addr_claim_count;
    uint32_t addr_save_cursor;
    uint32_t addr_snap_use_bytes;
    uint32_t addr_snap_save_cursor;
    uint32_t addr_gpr_subrange; /* 0 if not present */
    /* StackFrame layout & locals global addresses. */
    uint32_t addr_fr_size;
    uint32_t addr_fr_above;
    uint32_t addr_fr_outgoing;
    uint32_t addr_fr_linkage;
    uint32_t addr_fr_locals;
    uint32_t addr_locals_list;
    /* Inliner global addresses. */
    uint32_t addr_inline_threshold;
    /* IGNode layout parameters. */
    uint32_t node_stride;    /* 0x20 on Wii, 0x1E on GC/3.0a5.2 */
    uint32_t off_first_edge; /* 0x1C on Wii, 0x1A on GC/3.0a5.2 */
    /* PCode block-list head (0 = PCode records not supported for this binary). */
    uint32_t addr_block_list;
};

_Static_assert(sizeof(struct HookConfig) == 164, "HookConfig must match patch_pe.py pack_config (<41I)");

/*
 * Wii PCode layout (mwcc-wii-1.1 docs/WII_1_1_{SCHEDULER,SCHED_CORE,ALLOC_GRAPH}.md):
 *   PCodeBlock: +0x00 next, +0x0C predecessor / +0x10 successor edge lists,
 *               +0x14 first insn, +0x18 last insn, +0x1C index, +0x24 weight,
 *               +0x28 insn count, +0x2A flags (same offsets as GC).
 *   PCode:      +0x00 next, +0x04 prev, +0x08 block, +0x0C flags,
 *               +0x20 source position (+0x00 file, +0x04 offset, +0x08 line), +0x28 opcode,
 *               +0x2A operand count, +0x2C operands (stride 0x0E).
 *   Operand:    +0x00 kind, +0x01 class, +0x02 effect word, +0x04 register word;
 *               the first 12 bytes line up with the GC trace operand, so they are
 *               emitted as-is.
 */
#define WII_INSN_FLAGS 0x0C
#define WII_INSN_OPCODE 0x28
#define WII_INSN_ARGN 0x2A
#define WII_INSN_ARGS 0x2C
#define WII_ARG_STRIDE 0x0E
#define WII_TRACE_ARG_BYTES 12

__attribute__((section(".data")))
struct HookConfig g_cfg = { 0x4B4F4F48u };

static int32_t g_init_state = 0; /* 0=uninit, 1=enabled, -1=disabled */
static int32_t g_trace_schedule = 0;
static HANDLE g_trace_handle = (HANDLE)0;
static void *g_current_func_obj = (void *)0;
static uint32_t g_round_seq = 0;
static uint32_t g_sched_block_seq = 0;
static int32_t g_in_post_alloc = 0;

static char g_buf[16384];
static uint32_t g_buf_len = 0;

/*
 * Forced select orders (`MWCC_ORACLE_FORCE_ORDER`): entries separated by ';', each
 * `LINK CLASS ROUND v,v,...` -- a function's link name, a register class number, the
 * index of the colouring round of that class within the function (0 = first), and
 * vregs in the order select should colour them (the simplify stack from its head).
 * The listed nodes on the stack are put in that order in the slots they occupy;
 * the others keep theirs. Diagnostic only: it makes the compiler colour in an order
 * a model asks for, so the object shows what that order gives.
 */
#define FORCE_SPEC_LEN 32768
#define FORCE_MAX_STACK 8192
#define FORCE_MAX_VREG 32768
static char g_force_spec[FORCE_SPEC_LEN];
static uint32_t g_force_len = 0;
static int32_t g_force_truncated = 0;
static const char *g_current_link = (const char *)0;
/* Each outer-driver call's index in the compile: `ra.before seq=`, and `#SEQ` in place of a link name in
 * a force entry (a function's mangled name may not be cached yet when it is coloured). */
static uint32_t g_func_seq = 0;
static uint32_t g_current_seq = 0;
static uint32_t g_fn_round[5];
static uint32_t g_force_stack[FORCE_MAX_STACK];
static uint32_t g_force_slots[FORCE_MAX_STACK];
static uint32_t g_force_by_rank[FORCE_MAX_STACK];
static int16_t g_force_rank[FORCE_MAX_VREG];

#define INVALID_HANDLE_VAL ((HANDLE)(uintptr_t)0xFFFFFFFFu)
#define GENERIC_WRITE_FLAG 0x40000000u
#define FILE_SHARE_RW      0x00000003u
#define OPEN_ALWAYS_DISP   4u
#define FILE_ATTR_NORMAL   0x80u
#define FILE_END_METHOD    2u

static void flush_buf(void) {
    if (g_buf_len == 0 || g_trace_handle == (HANDLE)0 || g_trace_handle == INVALID_HANDLE_VAL) {
        g_buf_len = 0;
        return;
    }
    FnWriteFile pWriteFile = *(FnWriteFile *)(uintptr_t)g_cfg.iat_write_file;
    uint32_t off = 0;
    while (off < g_buf_len) {
        DWORD written = 0;
        BOOL ok = pWriteFile(g_trace_handle, g_buf + off, g_buf_len - off, &written, (void *)0);
        if (!ok || written == 0) {
            break;
        }
        off += written;
    }
    g_buf_len = 0;
}

static void put_ch(char c) {
    if (g_buf_len >= sizeof(g_buf) - 16) {
        flush_buf();
    }
    g_buf[g_buf_len++] = c;
}

static void put_str(const char *s) {
    if (!s) return;
    while (*s) {
        put_ch(*s++);
    }
}

static void put_str_safe(const char *s, uint32_t max_len) {
    if (!s) {
        put_ch('?');
        return;
    }
    uint32_t i = 0;
    while (i < max_len && s[i] != '\0') {
        char c = s[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            put_ch('_');
        } else if ((uint8_t)c < 0x20 || (uint8_t)c >= 0x7F) {
            put_ch('?');
        } else {
            put_ch(c);
        }
        i++;
    }
    if (i == 0) {
        put_ch('?');
    }
}

static void put_u32(uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0) {
        put_ch('0');
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        put_ch(tmp[--n]);
    }
}

static void put_i32(int32_t v) {
    if (v < 0) {
        put_ch('-');
        put_u32((uint32_t)(-(int64_t)v));
    } else {
        put_u32((uint32_t)v);
    }
}

static void put_hex(uint32_t v) {
    static const char hex[] = "0123456789abcdef";
    char tmp[8];
    int n = 0;
    if (v == 0) {
        put_ch('0');
        return;
    }
    while (v > 0) {
        tmp[n++] = hex[v & 0xFu];
        v >>= 4;
    }
    while (n > 0) {
        put_ch(tmp[--n]);
    }
}

static void put_hex2(uint8_t v) {
    static const char hex[] = "0123456789abcdef";
    put_ch(hex[(v >> 4) & 0xFu]);
    put_ch(hex[v & 0xFu]);
}

static int starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s != *prefix) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static void ensure_init(void) {
    if (g_init_state != 0) return;

    FnGetEnvironmentStrings pGetEnv = *(FnGetEnvironmentStrings *)(uintptr_t)g_cfg.iat_get_env_strings;
    FnFreeEnvironmentStringsA pFreeEnv = *(FnFreeEnvironmentStringsA *)(uintptr_t)g_cfg.iat_free_env_strings;
    FnCreateFileA pCreateFile = *(FnCreateFileA *)(uintptr_t)g_cfg.iat_create_file;
    FnSetFilePointer pSetFilePtr = *(FnSetFilePointer *)(uintptr_t)g_cfg.iat_set_file_ptr;

    char *env = pGetEnv();
    const char *trace_path = (const char *)0;
    if (env) {
        char *p = env;
        while (*p != '\0') {
            if (starts_with(p, "MWCC_ORACLE_TRACE_FILE=")) {
                trace_path = p + 23;
            } else if (str_eq(p, "MWCC_ORACLE_SCHEDULE=1")) {
                g_trace_schedule = 1;
            } else if (starts_with(p, "MWCC_ORACLE_FORCE_ORDER=")) {
                const char *v = p + 24;
                uint32_t n = 0;
                while (v[n] != '\0' && n + 1 < FORCE_SPEC_LEN) {
                    g_force_spec[n] = v[n];
                    n++;
                }
                g_force_spec[n] = '\0';
                /* A spec that does not fit is not applied: a cut list would force a wrong order. */
                g_force_len = v[n] == '\0' ? n : 0;
                g_force_truncated = v[n] != '\0';
            }
            while (*p != '\0') p++;
            p++;
        }
    }

    if (!trace_path || trace_path[0] == '\0') {
        if (env) pFreeEnv(env);
        g_init_state = -1;
        return;
    }

    HANDLE h = pCreateFile(
        trace_path,
        GENERIC_WRITE_FLAG,
        FILE_SHARE_RW,
        (void *)0,
        OPEN_ALWAYS_DISP,
        FILE_ATTR_NORMAL,
        (HANDLE)0
    );
    if (env) pFreeEnv(env);

    if (h == (HANDLE)0 || h == INVALID_HANDLE_VAL) {
        g_init_state = -1;
        return;
    }

    pSetFilePtr(h, 0, (int32_t *)0, FILE_END_METHOD);
    g_trace_handle = h;
    g_init_state = 1;
}

static uint32_t resolve_canonical_obj(uint32_t obj) {
    int guard = 0;
    while (obj != 0 && guard < 16) {
        uint8_t kind = *(const uint8_t *)(uintptr_t)(obj + 0x02);
        if (kind != 5) break;
        obj = *(const uint32_t *)(uintptr_t)(obj + 0x40);
        guard++;
    }
    return obj;
}

static const char *read_base_name(uint32_t obj) {
    if (!obj) return (const char *)0;
    uint32_t rec = *(const uint32_t *)(uintptr_t)(obj + 0x0C);
    if (!rec) return (const char *)0;
    return (const char *)(uintptr_t)(rec + 0x0A);
}

static const char *read_link_name(uint32_t obj) {
    if (!obj) return (const char *)0;
    uint8_t kind = *(const uint8_t *)(uintptr_t)(obj + 0x02);
    uint32_t rec = 0;
    if (kind == 1 || kind == 2 || kind == 7) {
        rec = *(const uint32_t *)(uintptr_t)(obj + 0x0C);
    } else if (kind == 0) {
        rec = *(const uint32_t *)(uintptr_t)(obj + 0x48);
    } else if (kind == 3 || kind == 4) {
        rec = *(const uint32_t *)(uintptr_t)(obj + 0x44);
    }
    if (!rec) return (const char *)0;
    return (const char *)(uintptr_t)(rec + 0x0A);
}

static void put_insn(const char *tag, uint32_t insn) {
    uint16_t op = *(const uint16_t *)(uintptr_t)(insn + WII_INSN_OPCODE);
    uint16_t argn = *(const uint16_t *)(uintptr_t)(insn + WII_INSN_ARGN);
    uint32_t flags = *(const uint32_t *)(uintptr_t)(insn + WII_INSN_FLAGS);
    if (argn > 64) argn = 0; /* defensive: never walk a garbage count */
    put_str(tag);
    put_str(" p=");
    put_hex(insn);
    put_str(" op=");
    put_u32((uint32_t)op);
    put_str(" flags=");
    put_hex(flags);
    put_str(" n=");
    put_u32((uint32_t)argn);
    /* +0x20: source position {+0x00 file, +0x04 offset, +0x08 line}. */
    uint32_t pos = *(const uint32_t *)(uintptr_t)(insn + 0x20);
    if (pos) {
        put_str(" line=");
        put_i32(*(const int32_t *)(uintptr_t)(pos + 0x08));
        put_str(" lfile=");
        put_hex(*(const uint32_t *)(uintptr_t)(pos + 0x00));
    }
    put_str(" ops=");
    for (uint32_t a = 0; a < argn; a++) {
        uint32_t arg = insn + WII_INSN_ARGS + a * WII_ARG_STRIDE;
        for (uint32_t b = 0; b < WII_TRACE_ARG_BYTES; b++) {
            put_hex2(*(const uint8_t *)(uintptr_t)(arg + b));
        }
        if (a + 1 < argn) put_ch(' ');
    }
    put_ch('\n');
}

static void emit_pcode_blocks(void) {
    if (!g_cfg.addr_block_list) return;
    uint32_t blk = *(const uint32_t *)(uintptr_t)g_cfg.addr_block_list;
    uint32_t bguard = 0;
    while (blk != 0 && bguard++ < 65536) {
        put_str("ra.block p=");
        put_hex(blk);
        put_str(" index=");
        put_i32(*(const int32_t *)(uintptr_t)(blk + 0x1C));
        put_str(" weight=");
        put_i32(*(const int32_t *)(uintptr_t)(blk + 0x24));
        put_str(" flags=");
        put_hex((uint32_t)*(const uint16_t *)(uintptr_t)(blk + 0x2A));
        /* Wii CFG edges are shared 0x10-byte records: +0x04 next in the source's
         * successor list, +0x08 next in the target's predecessor list, +0x0C
         * source block; the target is not stored.  Emit successor edge ids and
         * predecessor edge:source pairs; capture.py inverts them into succ=. */
        put_str(" sedge=");
        uint32_t edge = *(const uint32_t *)(uintptr_t)(blk + 0x10);
        uint32_t eguard = 0;
        while (edge != 0 && eguard++ < 4096) {
            put_hex(edge);
            put_ch(',');
            edge = *(const uint32_t *)(uintptr_t)(edge + 0x04);
        }
        put_str(" pedge=");
        edge = *(const uint32_t *)(uintptr_t)(blk + 0x0C);
        eguard = 0;
        while (edge != 0 && eguard++ < 4096) {
            put_hex(edge);
            put_ch(':');
            put_hex(*(const uint32_t *)(uintptr_t)(edge + 0x0C));
            put_ch(',');
            edge = *(const uint32_t *)(uintptr_t)(edge + 0x08);
        }
        put_str(" succ=\n");
        uint32_t insn = *(const uint32_t *)(uintptr_t)(blk + 0x14);
        uint32_t iguard = 0;
        while (insn != 0 && iguard++ < 65536) {
            put_insn("ra.i", insn);
            insn = *(const uint32_t *)(uintptr_t)(insn + 0x00);
        }
        blk = *(const uint32_t *)(uintptr_t)(blk + 0x00);
    }
}

#define PASS_SLOTS 64
#define PASS_NAME_LEN 28

struct PassSite {
    uint32_t orig;
    uint32_t site;
    char name[PASS_NAME_LEN];
};

extern struct PassSite g_pass_sites[PASS_SLOTS];
_Static_assert(sizeof(struct PassSite) == 36, "PASS_THUNK and patch_pe.py use a 36-byte PassSite");
static void emit_pass(const char *name, uint32_t site, const uint32_t *args);

static void emit_func_marker(const char *tag, void *func_obj) {
    uint32_t orig = (uint32_t)(uintptr_t)func_obj;
    uint32_t canon = resolve_canonical_obj(orig);
    const char *base = read_base_name(canon);
    const char *link = read_link_name(canon);

    put_str(tag);
    put_str(" function=");
    put_str_safe(base, 256);
    put_str(" link=");
    put_str_safe(link ? link : base, 512);
    put_str(" obj=");
    put_hex(canon);
    put_str(" seq=");
    put_u32(g_current_seq);
    put_ch('\n');
    emit_pcode_blocks();
    put_str("ra.end\n");
}

__attribute__((cdecl))
void hook_outer_driver(void *func_obj) {
    ensure_init();
    FnOuterDriver orig = (FnOuterDriver)(uintptr_t)g_cfg.orig_outer_driver;
    if (g_init_state < 0) {
        orig(func_obj);
        return;
    }

    void *prev_obj = g_current_func_obj;
    const char *prev_link = g_current_link;
    uint32_t prev_seq = g_current_seq;
    g_current_seq = g_func_seq++;
    uint32_t prev_rounds[5];
    for (uint32_t i = 0; i < 5; i++) {
        prev_rounds[i] = g_fn_round[i];
        g_fn_round[i] = 0;
    }
    g_current_func_obj = func_obj;
    {
        uint32_t canon = resolve_canonical_obj((uint32_t)(uintptr_t)func_obj);
        const char *link = read_link_name(canon);
        g_current_link = link ? link : read_base_name(canon);
    }
    g_in_post_alloc = 0;
    g_sched_block_seq = 0;
    if (g_pass_sites[0].site != 0) emit_pass("colorinstructions", 0, (const uint32_t *)0);
    emit_func_marker("ra.before", func_obj);
    if (g_force_truncated) put_str("ra.force error=spec_too_long\n");
    flush_buf();

    orig(func_obj);

    g_in_post_alloc = 1;
    emit_func_marker("ra.after", func_obj);
    flush_buf();
    g_current_func_obj = prev_obj;
    g_current_link = prev_link;
    g_current_seq = prev_seq;
    for (uint32_t i = 0; i < 5; i++) g_fn_round[i] = prev_rounds[i];
}

/* The forced entry for this function, class and round: its order list (or 0). */
static const char *force_entry(uint32_t cls, uint32_t round) {
    if (g_force_len == 0) return (const char *)0;
    const char *p = g_force_spec;
    while (*p) {
        while (*p == ';' || *p == ' ') p++;
        if (!*p) break;
        const char *name = p;
        while (*p && *p != ' ' && *p != ';') p++;
        uint32_t name_len = (uint32_t)(p - name);
        uint32_t fields[2] = {0, 0};
        int ok = 1;
        for (int f = 0; f < 2; f++) {
            if (*p != ' ') { ok = 0; break; }
            while (*p == ' ') p++;
            if (*p < '0' || *p > '9') { ok = 0; break; }
            while (*p >= '0' && *p <= '9') fields[f] = fields[f] * 10 + (uint32_t)(*p++ - '0');
        }
        if (ok && *p == ' ') {
            while (*p == ' ') p++;
            int named = 0;
            if (name_len > 1 && name[0] == '#') {
                uint32_t seq = 0, i = 1;
                while (i < name_len && name[i] >= '0' && name[i] <= '9') seq = seq * 10 + (uint32_t)(name[i++] - '0');
                named = i == name_len && seq == g_current_seq;
            } else if (g_current_link) {
                uint32_t i = 0;
                while (i < name_len && g_current_link[i] == name[i]) i++;
                named = i == name_len && g_current_link[i] == '\0';
            }
            if (named && fields[0] == cls && fields[1] == round) {
                return p;
            }
        }
        while (*p && *p != ';') p++;
    }
    return (const char *)0;
}

/* Reorder the simplify stack per a forced entry; returns the new head. */
static uint32_t apply_force(uint32_t head, const char *list, uint32_t cls, uint32_t round) {
    uint32_t nodes_base = *(const uint32_t *)(uintptr_t)g_cfg.addr_ig_nodes;
    uint32_t stride = g_cfg.node_stride;
    uint32_t n = 0;
    uint32_t cur = head;
    while (cur != 0 && n < FORCE_MAX_STACK) {
        g_force_stack[n++] = cur;
        cur = *(const uint32_t *)(uintptr_t)(cur + 0x00);
    }
    put_str("ra.force cls=");
    put_u32(cls);
    put_str(" round=");
    put_u32(round);
    if (cur != 0 || nodes_base == 0 || stride == 0) {
        put_str(" error=stack\n");
        return head;
    }
    for (uint32_t v = 0; v < FORCE_MAX_VREG; v++) g_force_rank[v] = -3;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t v = (g_force_stack[i] - nodes_base) / stride;
        if (v < FORCE_MAX_VREG) g_force_rank[v] = -1;
    }
    uint32_t listed = 0, present = 0, rank = 0;
    const char *p = list;
    while (*p >= '0' && *p <= '9') {
        uint32_t v = 0;
        while (*p >= '0' && *p <= '9') v = v * 10 + (uint32_t)(*p++ - '0');
        if (*p == ',') p++;
        listed++;
        if (v < FORCE_MAX_VREG && g_force_rank[v] == -1) {
            g_force_rank[v] = (int16_t)rank;
            g_force_by_rank[rank] = nodes_base + v * stride;
            rank++;
            present++;
        }
    }
    uint32_t slots = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t v = (g_force_stack[i] - nodes_base) / stride;
        if (v < FORCE_MAX_VREG && g_force_rank[v] >= 0) g_force_slots[slots++] = i;
    }
    uint32_t moved = 0;
    for (uint32_t k = 0; k < slots; k++) {
        uint32_t i = g_force_slots[k];
        if (g_force_stack[i] != g_force_by_rank[k]) moved++;
        g_force_stack[i] = g_force_by_rank[k];
    }
    for (uint32_t i = 0; i < n; i++) {
        *(uint32_t *)(uintptr_t)(g_force_stack[i] + 0x00) = i + 1 < n ? g_force_stack[i + 1] : 0;
    }
    put_str(" stack=");
    put_u32(n);
    put_str(" listed=");
    put_u32(listed);
    put_str(" present=");
    put_u32(present);
    put_str(" moved=");
    put_u32(moved);
    put_ch('\n');
    return n ? g_force_stack[0] : head;
}

__attribute__((cdecl))
int32_t hook_select_colors(void *stack_head) {
    ensure_init();
    FnSelectColors orig = (FnSelectColors)(uintptr_t)g_cfg.orig_select_colors;
    if (g_init_state < 0) {
        return orig(stack_head);
    }

    int8_t cls = *(const int8_t *)(uintptr_t)g_cfg.addr_active_class;
    if (cls < 0 || cls >= 5) {
        return orig(stack_head);
    }

    uint32_t ucls = (uint32_t)cls;
    uint32_t start = ((const uint32_t *)(uintptr_t)g_cfg.addr_class_bounds)[ucls];
    uint32_t count = ((const uint32_t *)(uintptr_t)g_cfg.addr_nextvirt)[ucls];
    uint32_t nodes_base = *(const uint32_t *)(uintptr_t)g_cfg.addr_ig_nodes;
    uint32_t stride = g_cfg.node_stride;
    uint32_t off_edge = g_cfg.off_first_edge;

    uint32_t vol_cnt = ((const uint32_t *)(uintptr_t)g_cfg.addr_vol_count)[ucls];
    uint32_t claim_cnt = ((const uint32_t *)(uintptr_t)g_cfg.addr_claim_count)[ucls];
    uint32_t k = vol_cnt + claim_cnt;
    uint32_t round_id = g_round_seq++;
    uint32_t fn_round = g_fn_round[ucls]++;

    /* 1. ra.graph (mwcc-tools compatible) */
    put_str("ra.graph cls=");
    put_u32(ucls);
    put_str(" k=");
    put_u32(k);
    put_str(" start=");
    put_u32(start);
    put_str(" count=");
    put_u32(count);
    put_str(" round=");
    put_u32(round_id);
    put_ch('\n');

    /* 2. mw.pool (extra Wii/GC pool state for exact coloring_model.py replay) */
    int16_t snap_cursor = *(const int16_t *)(uintptr_t)g_cfg.addr_snap_save_cursor;
    uint8_t gpr_sub = g_cfg.addr_gpr_subrange
        ? *(const uint8_t *)(uintptr_t)g_cfg.addr_gpr_subrange
        : 0;
    const uint8_t *snap_use = (const uint8_t *)(uintptr_t)g_cfg.addr_snap_use_bytes;
    const uint32_t *vol_row = (const uint32_t *)(uintptr_t)(g_cfg.addr_vol_table + ucls * 128u);
    const uint32_t *claim_row = (const uint32_t *)(uintptr_t)(g_cfg.addr_claim_table + ucls * 128u);

    put_str("mw.pool cls=");
    put_u32(ucls);
    put_str(" cursor=");
    put_i32((int32_t)snap_cursor);
    put_str(" gpr_sub=");
    put_u32((uint32_t)gpr_sub);
    put_str(" use=");
    for (uint32_t i = 0; i < 32; i++) {
        put_hex2(snap_use[i]);
    }
    put_str(" vol=");
    for (uint32_t i = 0; i < vol_cnt && i < 32; i++) {
        if (i) put_ch(',');
        put_u32(vol_row[i]);
    }
    put_str(" claim=");
    for (uint32_t i = 0; i < claim_cnt && i < 32; i++) {
        if (i) put_ch(',');
        put_u32(claim_row[i]);
    }
    /* Coalescing parent array (s16[count]) */
    uint32_t coal_ptr = *(const uint32_t *)(uintptr_t)g_cfg.addr_coalesce_parent;
    if (coal_ptr != 0 && count > 0) {
        const int16_t *coal = (const int16_t *)(uintptr_t)coal_ptr;
        put_str(" coal=");
        uint32_t first_c = 1;
        for (uint32_t v = start; v < count; v++) {
            int16_t par = coal[v];
            if (par >= 0 && (uint32_t)par != v) {
                if (!first_c) put_ch(',');
                first_c = 0;
                put_u32(v);
                put_ch(':');
                put_i32((int32_t)par);
            }
        }
    }
    put_ch('\n');

    /* 3. ra.node for each virtual register in [start..count) */
    if (nodes_base != 0) {
        for (uint32_t v = start; v < count; v++) {
            uint32_t node = nodes_base + v * stride;
            uint32_t obj = *(const uint32_t *)(uintptr_t)(node + 0x04);
            int32_t cost = *(const int32_t *)(uintptr_t)(node + 0x0C);
            int16_t vreg = *(const int16_t *)(uintptr_t)(node + 0x10);
            int16_t preg = *(const int16_t *)(uintptr_t)(node + 0x12);
            uint16_t flags = *(const uint16_t *)(uintptr_t)(node + 0x14);
            int16_t post_deg = *(const int16_t *)(uintptr_t)(node + 0x16);
            uint16_t deg = *(const uint16_t *)(uintptr_t)(node + 0x18);
            uint32_t edge = *(const uint32_t *)(uintptr_t)(node + off_edge);

            put_str("ra.node v=");
            put_u32(v);
            put_str(" p=");
            put_hex(node);
            put_str(" deg=");
            put_u32((uint32_t)deg);
            put_str(" pdeg=");
            put_i32((int32_t)post_deg);
            put_str(" flags=");
            put_hex((uint32_t)flags);
            put_str(" color=");
            put_i32((int32_t)preg);
            put_str(" cost=");
            put_i32(cost);
            put_str(" obj=");
            put_hex(obj);
            if (obj != 0) {
                const char *oname = read_base_name(obj);
                if (oname && (uint8_t)oname[0] >= 0x20 && (uint8_t)oname[0] < 0x7F) {
                    put_str(" oname=");
                    put_str_safe(oname, 256);
                }
            }
            put_str(" n=");
            uint32_t first_n = 1;
            uint32_t edge_guard = 0;
            while (edge != 0 && edge_guard < 4096) {
                int16_t lo = *(const int16_t *)(uintptr_t)(edge + 0x0C);
                int16_t hi = *(const int16_t *)(uintptr_t)(edge + 0x0E);
                int16_t other;
                uint32_t next_edge;
                if (lo == vreg) {
                    other = hi;
                    next_edge = *(const uint32_t *)(uintptr_t)(edge + 0x04);
                } else {
                    other = lo;
                    next_edge = *(const uint32_t *)(uintptr_t)(edge + 0x08);
                }
                if (!first_n) put_ch(',');
                first_n = 0;
                put_i32((int32_t)other);
                edge = next_edge;
                edge_guard++;
            }
            put_ch('\n');
        }
    }

    /* Forced select order: reorder before ra.order, so the trace shows the order select used. */
    {
        const char *list = force_entry(ucls, fn_round);
        if (list) {
            stack_head = (void *)(uintptr_t)apply_force((uint32_t)(uintptr_t)stack_head, list, ucls, fn_round);
        }
    }

    /* 4. ra.order (simplify stack walk) */
    put_str("ra.order cls=");
    put_u32(ucls);
    put_str(" v=");
    {
        uint32_t cur = (uint32_t)(uintptr_t)stack_head;
        uint32_t first_o = 1;
        uint32_t guard = 0;
        while (cur != 0 && guard < 8192) {
            int32_t cost = *(const int32_t *)(uintptr_t)(cur + 0x0C);
            if (!first_o) put_ch(',');
            first_o = 0;
            put_hex(cur);
            put_ch(':');
            put_i32(cost);
            cur = *(const uint32_t *)(uintptr_t)(cur + 0x00);
            guard++;
        }
    }
    put_ch('\n');

    /* Call original Coloring_SelectColors */
    int32_t ok = orig(stack_head);

    /* 5. ra.select (post-coloring registers, used-register bitmasks, and flags) */
    uint32_t mask_before = 0;
    uint32_t mask_after = 0;
    const uint8_t *post_use = (const uint8_t *)(uintptr_t)(g_cfg.addr_use_bytes + ucls * 32u);
    for (uint32_t i = 0; i < 32; i++) {
        if (snap_use[i]) mask_before |= (1u << i);
        if (post_use[i]) mask_after |= (1u << i);
    }

    put_str("ra.select cls=");
    put_u32(ucls);
    put_str(" mask=");
    put_hex(mask_before);
    put_str(" after=");
    put_hex(mask_after);
    put_str(" ok=");
    put_i32(ok);
    put_str(" v=");
    {
        uint32_t cur = (uint32_t)(uintptr_t)stack_head;
        uint32_t first_s = 1;
        uint32_t guard = 0;
        while (cur != 0 && guard < 8192) {
            int16_t preg = *(const int16_t *)(uintptr_t)(cur + 0x12);
            uint16_t flags = *(const uint16_t *)(uintptr_t)(cur + 0x14);
            if (!first_s) put_ch(',');
            first_s = 0;
            put_hex(cur);
            put_ch(':');
            put_i32((int32_t)preg);
            put_ch(':');
            put_hex((uint32_t)flags);
            cur = *(const uint32_t *)(uintptr_t)(cur + 0x00);
            guard++;
        }
    }
    put_ch('\n');
    flush_buf();

    return ok;
}

__attribute__((cdecl))
void *hook_mangle_34(void *obj) {
    ensure_init();
    FnMangle orig = (FnMangle)(uintptr_t)g_cfg.orig_mangle_34;
    void *res = orig(obj);
    if (g_init_state > 0 && res != (void *)0) {
        uint32_t raw = (uint32_t)(uintptr_t)obj;
        uint32_t canon = resolve_canonical_obj(raw);
        put_str("mw.mangle obj=");
        put_hex(canon ? canon : raw);
        if (canon && canon != raw) {
            put_str(" raw_obj=");
            put_hex(raw);
        }
        put_str(" kind=34 link=");
        put_str_safe((const char *)res + 0x0A, 512);
        put_ch('\n');
        flush_buf();
    }
    return res;
}

__attribute__((cdecl))
void *hook_mangle_0(void *obj) {
    ensure_init();
    FnMangle orig = (FnMangle)(uintptr_t)g_cfg.orig_mangle_0;
    void *res = orig(obj);
    if (g_init_state > 0 && res != (void *)0) {
        uint32_t raw = (uint32_t)(uintptr_t)obj;
        uint32_t canon = resolve_canonical_obj(raw);
        put_str("mw.mangle obj=");
        put_hex(canon ? canon : raw);
        if (canon && canon != raw) {
            put_str(" raw_obj=");
            put_hex(raw);
        }
        put_str(" kind=0 link=");
        put_str_safe((const char *)res + 0x0A, 512);
        put_ch('\n');
        flush_buf();
    }
    return res;
}

__attribute__((cdecl))
void hook_stack_frame(void) {
    ensure_init();
    FnStackFrame orig = (FnStackFrame)(uintptr_t)g_cfg.orig_stack_frame;
    orig();
    if (g_init_state <= 0) {
        return;
    }

    int32_t fr_size = *(const int32_t *)(uintptr_t)g_cfg.addr_fr_size;
    int32_t fr_above = *(const int32_t *)(uintptr_t)g_cfg.addr_fr_above;
    int32_t fr_outgoing = *(const int32_t *)(uintptr_t)g_cfg.addr_fr_outgoing;
    int32_t fr_linkage = *(const int32_t *)(uintptr_t)g_cfg.addr_fr_linkage;
    int32_t fr_locals = *(const int32_t *)(uintptr_t)g_cfg.addr_fr_locals;

    put_str("fr.begin\n");

    /* Emit per-local stack slots (fr.local) from g_locals_list. */
    if (g_cfg.addr_locals_list != 0) {
        uint32_t node = *(const uint32_t *)(uintptr_t)g_cfg.addr_locals_list;
        uint32_t guard = 0;
        while (node != 0 && guard < 2048) {
            uint32_t obj = *(const uint32_t *)(uintptr_t)(node + 0x04);
            if (obj != 0 && *(const uint8_t *)(uintptr_t)(obj + 0x02) == 1) {
                const char *lname = read_base_name(obj);
                uint32_t ty = *(const uint32_t *)(uintptr_t)(obj + 0x10);
                int32_t lsize = ty ? *(const int32_t *)(uintptr_t)(ty + 0x02) : -1;
                int32_t loff = *(const int32_t *)(uintptr_t)(obj + 0x48);
                uint32_t vi = *(const uint32_t *)(uintptr_t)(obj + 0x40);
                int32_t reg = 0;
                int32_t used = 0;
                if (vi != 0) {
                    uint8_t vused = *(const uint8_t *)(uintptr_t)(vi + 0x09);
                    uint8_t vflags = *(const uint8_t *)(uintptr_t)(vi + 0x0E);
                    used = (vused != 0 || (vflags & 0x03u) != 0) ? 1 : 0;
                    if (vflags & 0x02u) {
                        /* Allocated to a register (non-zero tells mwcc-trace it's not on stack). */
                        reg = (int32_t)*(const int16_t *)(uintptr_t)(vi + 0x10) + 1;
                    }
                }
                put_str("fr.local name=");
                put_str_safe(lname, 256);
                put_str(" offset=");
                put_i32(loff);
                put_str(" size=");
                put_i32(lsize);
                put_str(" reg=");
                put_i32(reg);
                put_str(" used=");
                put_i32(used);
                put_ch('\n');
            }
            node = *(const uint32_t *)(uintptr_t)(node + 0x00);
            guard++;
        }
    }

    put_str("fr.layout linkage=");
    put_i32(fr_linkage);
    put_str(" outgoing=");
    put_i32(fr_outgoing);
    put_str(" locals=");
    put_i32(fr_locals);
    put_str(" above=");
    put_i32(fr_above);
    put_str(" size=");
    put_i32(fr_size);
    put_str("\nfr.end\n");
    g_sched_block_seq = 0;
    flush_buf();
}

__attribute__((cdecl))
int32_t hook_inline_cost(void *info, int32_t running, int32_t depth) {
    ensure_init();
    FnInlineCost orig = (FnInlineCost)(uintptr_t)g_cfg.orig_inline_cost;
    int32_t cost = orig(info, running, depth);
    if (g_init_state <= 0) {
        return cost;
    }

    int32_t nstmts = info ? *(const int32_t *)(uintptr_t)((uint32_t)(uintptr_t)info + 0x08) : -1;
    int32_t threshold = g_cfg.addr_inline_threshold
        ? *(const int32_t *)(uintptr_t)g_cfg.addr_inline_threshold
        : 0;

    put_str("inl.cost nstmts=");
    put_i32(nstmts);
    put_str(" running=");
    put_i32(running);
    put_str(" depth=");
    put_i32(depth);
    put_str(" cost=");
    put_i32(cost);
    put_str(" threshold=");
    put_i32(threshold);
    put_str(" nest=0\n");
    flush_buf();
    return cost;
}

__attribute__((cdecl))
uint32_t hook_inline_can(
    uint32_t a0, void *call_node, void *out_flag,
    uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6)
{
    ensure_init();
    FnInlineCan orig = (FnInlineCan)(uintptr_t)g_cfg.orig_inline_can;
    uint32_t res = orig(a0, call_node, out_flag, a3, a4, a5, a6) & 0xFFu;
    if (g_init_state <= 0 || call_node == (void *)0) {
        return res;
    }

    uint32_t cn = (uint32_t)(uintptr_t)call_node;
    uint32_t funcref = *(const uint32_t *)(uintptr_t)(cn + 0x10);
    if (!funcref) {
        return res;
    }
    uint32_t fobj = *(const uint32_t *)(uintptr_t)(funcref + 0x10);
    uint32_t canon = resolve_canonical_obj(fobj);
    if (!canon) {
        return res;
    }

    const char *base = read_base_name(canon);
    const char *link = read_link_name(canon);
    uint32_t inline_bit = ((*(const uint32_t *)(uintptr_t)(canon + 0x14)) & 0x10u) ? 1u : 0u;

    put_str("inl.can function=");
    put_str_safe(base, 256);
    put_str(" result=");
    put_u32(res ? 1u : 0u);
    put_str(" depth=0 inline_bit=");
    put_u32(inline_bit);
    put_str(" always=0 auto=1 limit=0 body=1 nstmts=-1 line=0 link=");
    put_str_safe(link ? link : base, 512);
    put_str(" obj=");
    put_hex(canon);
    put_str(" chain=\n");
    flush_buf();
    return res;
}

__attribute__((cdecl))
void hook_schedule_block(void *block) {
    ensure_init();
    FnScheduleBlock orig = (FnScheduleBlock)(uintptr_t)g_cfg.orig_schedule_block;
    /* Records use the Wii PCode layout; GC/3.0a5.2 is not mapped. */
    if (g_init_state <= 0 || !g_trace_schedule || block == (void *)0 || g_cfg.compiler_id == 3) {
        orig(block);
        return;
    }

    uint32_t blk_va = (uint32_t)(uintptr_t)block;
    uint32_t idx = g_sched_block_seq++;
    uint32_t is_virt = g_in_post_alloc ? 0u : 1u;

    put_str("sc.block p=");
    put_hex(blk_va);
    put_str(" index=");
    put_u32(idx);
    put_str(" virtual=");
    put_u32(is_virt);
    put_ch('\n');

    /* Pre-schedule instruction list: PCodeBlock+0x14 first insn, PCode+0x00 next. */
    uint32_t insn = *(const uint32_t *)(uintptr_t)(blk_va + 0x14);
    uint32_t guard = 0;
    while (insn != 0 && guard < 4096) {
        put_insn("sc.i", insn);
        insn = *(const uint32_t *)(uintptr_t)(insn + 0x00);
        guard++;
    }

    orig(block);

    /* Post-schedule instruction order */
    put_str("sc.after order=");
    insn = *(const uint32_t *)(uintptr_t)(blk_va + 0x14);
    guard = 0;
    uint32_t first = 1;
    while (insn != 0 && guard < 4096) {
        if (!first) put_ch(',');
        first = 0;
        put_hex(insn);
        insn = *(const uint32_t *)(uintptr_t)(insn + 0x00);
        guard++;
    }
    put_ch('\n');
    flush_buf();
}

/*
 * Optimizer pass provenance (`ra.pass`).
 *
 * patch_pe.py redirects each listed backend pass call site (CodeGen driver,
 * globallyoptimizepcode, optimizelevel4) to one of the thunks below. A thunk
 * saves every register, logs the pass about to run with the current virtual
 * register counters (nextvirt[class], class 0..4), restores the registers and
 * tail-jumps to the original callee with the caller's arguments and return
 * address untouched. Registers numbered from one record's counter up to the
 * next record's were created by the earlier pass; numbers below the first
 * record's counter come from code generation.
 */
__attribute__((section(".data"), used))
struct PassSite g_pass_sites[PASS_SLOTS] = { { 0x53534150u, 0, { 0 } } };

static void emit_pass(const char *name, uint32_t site, const uint32_t *args) {
    const uint32_t *counters = (const uint32_t *)(uintptr_t)g_cfg.addr_nextvirt;
    put_str("ra.pass name=");
    put_str_safe(name, PASS_NAME_LEN);
    put_str(" site=");
    put_hex(site);
    put_str(" v=");
    for (uint32_t c = 0; c < 5; c++) {
        if (c) put_ch(',');
        put_u32(counters[c]);
    }
    if (args) {
        /* Statement markers: the callee's first argument points at the statement's source position. */
        const uint32_t *pos = (const uint32_t *)(uintptr_t)args[0];
        if (pos) {
            /* source position: +0x00 file, +0x04 character offset, +0x08 line */
            put_str(" lfile=");
            put_hex(pos[0]);
            put_str(" line=");
            put_i32((int32_t)pos[2]);
            put_str(" offset=");
            put_u32(pos[1]);
        }
    }
    put_ch('\n');
}

__attribute__((cdecl, used))
void hook_pass_log(uint32_t slot, const uint32_t *args) {
    ensure_init();
    if (g_init_state <= 0 || slot >= PASS_SLOTS || g_pass_sites[slot].site == 0) return;
    const char *name = g_pass_sites[slot].name;
    int statement = name[0] == 's' && name[1] == 't' && name[2] == 'm' && name[3] == 't' && name[4] == 0;
    emit_pass(name, g_pass_sites[slot].site, statement ? args : (const uint32_t *)0);
}

#define PASS_THUNK(n)                                         \
    __asm__(".text\n"                                         \
            ".globl hook_pass_" #n "\n"                       \
            "hook_pass_" #n ":\n"                             \
            "  pushal\n"                                      \
            "  pushfl\n"                                      \
            "  leal 40(%esp), %eax\n"                         \
            "  pushl %eax\n"                                  \
            "  pushl $" #n "\n"                               \
            "  call hook_pass_log\n"                          \
            "  addl $8, %esp\n"                               \
            "  popfl\n"                                       \
            "  popal\n"                                       \
            "  jmp *(g_pass_sites + " #n " * 36)\n"              \
            ".previous\n");
PASS_THUNK(0) PASS_THUNK(1) PASS_THUNK(2) PASS_THUNK(3) PASS_THUNK(4) PASS_THUNK(5) PASS_THUNK(6) PASS_THUNK(7)
PASS_THUNK(8) PASS_THUNK(9) PASS_THUNK(10) PASS_THUNK(11) PASS_THUNK(12) PASS_THUNK(13) PASS_THUNK(14) PASS_THUNK(15)
PASS_THUNK(16) PASS_THUNK(17) PASS_THUNK(18) PASS_THUNK(19) PASS_THUNK(20) PASS_THUNK(21) PASS_THUNK(22) PASS_THUNK(23)
PASS_THUNK(24) PASS_THUNK(25) PASS_THUNK(26) PASS_THUNK(27) PASS_THUNK(28) PASS_THUNK(29) PASS_THUNK(30) PASS_THUNK(31)
PASS_THUNK(32) PASS_THUNK(33) PASS_THUNK(34) PASS_THUNK(35) PASS_THUNK(36) PASS_THUNK(37) PASS_THUNK(38) PASS_THUNK(39)
PASS_THUNK(40) PASS_THUNK(41) PASS_THUNK(42) PASS_THUNK(43) PASS_THUNK(44) PASS_THUNK(45) PASS_THUNK(46) PASS_THUNK(47)
PASS_THUNK(48) PASS_THUNK(49) PASS_THUNK(50) PASS_THUNK(51) PASS_THUNK(52) PASS_THUNK(53) PASS_THUNK(54) PASS_THUNK(55)
PASS_THUNK(56) PASS_THUNK(57) PASS_THUNK(58) PASS_THUNK(59) PASS_THUNK(60) PASS_THUNK(61) PASS_THUNK(62) PASS_THUNK(63)
