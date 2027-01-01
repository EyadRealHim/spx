/* M4.3: Portable policy decision engine (no OS/kernel headers required). */
#include "policy_core.h"

static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static size_t cstr_len(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n] != '\0') n++;
    return n;
}

static int starts_with_ci(const char *s, const char *prefix) {
    size_t i = 0;
    if (!s || !prefix) return 0;
    while (prefix[i] != '\0') {
        if (s[i] == '\0' || ascii_lower(s[i]) != ascii_lower(prefix[i])) {
            return 0;
        }
        i++;
    }
    return 1;
}

static int is_boundary(char c) {
    return c == '\0' || c == '\\';
}

/* Directory-boundary-aware case-insensitive prefix match. */
static int matches_rule_prefix(const char *path, const char *prefix) {
    size_t plen = cstr_len(prefix);
    while (plen > 0 && prefix[plen - 1] == '\\') plen--;
    if (plen == 0) return 0;
    for (size_t i = 0; i < plen; i++) {
        if (path[i] == '\0' || ascii_lower(path[i]) != ascii_lower(prefix[i])) {
            return 0;
        }
    }
    return is_boundary(path[plen]);
}

static int is_write_op(SbxOp op) {
    return op == SBX_OP_WRITE || op == SBX_OP_DELETE || op == SBX_OP_SETINFO;
}

static int has_traversal_segment(const char *s) {
    size_t i = 0;
    while (s[i] != '\0') {
        size_t start = i;
        while (s[i] != '\0' && s[i] != '\\') i++;
        size_t len = i - start;
        /* Trim trailing dots/spaces just like Windows path normalization. */
        while (len > 0 && (s[start + len - 1] == '.' || s[start + len - 1] == ' ')) {
            len--;
        }
        if (start < i && len == 0) {
            return 1; /* ".", "..", ".. ", "..." */
        }
        if (s[i] == '\\') i++;
    }
    return 0;
}

static int is_safe_dos_device(const char *s) {
    if (starts_with_ci(s, "PIPE\\") || starts_with_ci(s, "Mailslot\\")) return 1;
    const char *exact[] = { "NUL", "CON", "CONIN$", "CONOUT$", "AUX", "PRN" };
    for (size_t k = 0; k < sizeof(exact) / sizeof(exact[0]); k++) {
        size_t elen = cstr_len(exact[k]);
        if (starts_with_ci(s, exact[k]) && s[elen] == '\0') return 1;
    }
    const char *num = NULL;
    if (starts_with_ci(s, "COM")) num = s + 3;
    else if (starts_with_ci(s, "LPT")) num = s + 3;
    if (num && num[0] != '\0') {
        for (size_t i = 0; num[i] != '\0'; i++) {
            if (num[i] < '0' || num[i] > '9') return 0;
        }
        return 1;
    }
    return 0;
}

static int is_safe_nt_device(const char *path) {
    const char *devs[] = {
        "\\Device\\NamedPipe",
        "\\Device\\Mailslot",
        "\\Device\\Null",
        "\\Device\\ConDrv",
        "\\Device\\KsecDD",
        "\\Device\\CNG",
        "\\Device\\DeviceApi",
        "\\Device\\Afd",
        "\\Device\\Tcp",
        "\\Device\\Tcp6",
        "\\Device\\Udp",
        "\\Device\\Udp6",
        "\\Device\\RawIp",
        "\\Device\\RawIp6",
        "\\Device\\Nsi",
        "\\Device\\Ip",
        "\\Device\\Ip6",
        "\\Device\\NetBT_Tcpip"
    };
    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        if (starts_with_ci(path, devs[i])) {
            size_t len = cstr_len(devs[i]);
            if (is_boundary(path[len])) return 1;
        }
    }
    return 0;
}

static int is_box_internal(const char *drive_path, const char *box_root) {
    if (!box_root || box_root[0] == '\0') return 0;
    if (!matches_rule_prefix(drive_path, box_root)) return 0;
    size_t rlen = cstr_len(box_root);
    while (rlen > 0 && box_root[rlen - 1] == '\\') rlen--;
    if (drive_path[rlen] == '\0') return 1;
    const char *rel = drive_path + rlen + 1;
    if (starts_with_ci(rel, "sbx.conf") && is_boundary(rel[8])) return 1;
    if (starts_with_ci(rel, "sbx.log") && is_boundary(rel[7])) return 1;
    if (starts_with_ci(rel, "sbx_hook")) return 1;
    if (starts_with_ci(rel, "deleted") && is_boundary(rel[7])) return 1;
    return 0;
}

SbxAction sbx_decide(const SbxRuleSet *rules, const char *path, SbxOp op) {
    if (!rules || !path || path[0] == '\0') return SBX_ACT_DENY;
    if (op != SBX_OP_READ && op != SBX_OP_WRITE && op != SBX_OP_DELETE && op != SBX_OP_SETINFO) {
        return SBX_ACT_DENY;
    }

    int write = is_write_op(op);

    /* Strip DOS/NT object prefix if present. */
    const char *s = NULL;
    if (starts_with_ci(path, "\\??\\")) s = path + 4;
    else if (starts_with_ci(path, "\\DosDevices\\")) s = path + 12;
    else if (starts_with_ci(path, "\\\\?\\")) s = path + 4;
    else if (starts_with_ci(path, "\\GLOBAL??\\")) s = path + 10;

    if (!s) {
        if (starts_with_ci(path, "\\Device\\Mup") || starts_with_ci(path, "\\Device\\LanmanRedirector")) {
            return (rules->block_network || write) ? SBX_ACT_DENY : SBX_ACT_ALLOW;
        }
        /* Direct Win32 drive form (e.g., C:\...) */
        if (((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
            path[1] == ':' && path[2] == '\\') {
            s = path;
        } else {
            return is_safe_nt_device(path) ? SBX_ACT_ALLOW : (write ? SBX_ACT_DENY : SBX_ACT_ALLOW);
        }
    }

    while (starts_with_ci(s, "Global\\")) s += 7;

    if (starts_with_ci(s, "UNC\\")) {
        return (rules->block_network || write) ? SBX_ACT_DENY : SBX_ACT_ALLOW;
    }

    if (starts_with_ci(s, "GLOBALROOT") || starts_with_ci(s, "Volume{") ||
        starts_with_ci(s, "PhysicalDrive") || starts_with_ci(s, "HarddiskVolume")) {
        return write ? SBX_ACT_DENY : SBX_ACT_ALLOW;
    }

    if (is_safe_dos_device(s)) {
        return SBX_ACT_ALLOW;
    }

    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) ||
        s[1] != ':' || s[2] != '\\') {
        /* Unrecognized alias under \??\, \\?\, \DosDevices\, or \GLOBAL??\. */
        return write ? SBX_ACT_DENY : SBX_ACT_ALLOW;
    }

    if (has_traversal_segment(s + 3)) {
        return SBX_ACT_DENY;
    }

    if (is_box_internal(s, rules->box_root) && write) {
        return SBX_ACT_DENY;
    }

    /* Block rules ALWAYS beat passthrough rules. */
    for (size_t i = 0; i < rules->block_count; i++) {
        if (matches_rule_prefix(s, rules->block_list[i])) {
            return SBX_ACT_DENY;
        }
    }

    for (size_t i = 0; i < rules->passthrough_count; i++) {
        if (matches_rule_prefix(s, rules->passthrough_list[i])) {
            return SBX_ACT_ALLOW;
        }
    }

    return write ? SBX_ACT_REDIRECT : SBX_ACT_ALLOW;
}
