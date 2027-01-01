/* M4.4: C runner for driver/vectors.txt against driver/policy_core.c. */
#include "policy_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SbxOp parse_op(const char *s) {
    if (strcmp(s, "read") == 0) return SBX_OP_READ;
    if (strcmp(s, "write") == 0) return SBX_OP_WRITE;
    if (strcmp(s, "delete") == 0) return SBX_OP_DELETE;
    if (strcmp(s, "setinfo") == 0) return SBX_OP_SETINFO;
    return (SbxOp)0;
}

static const char *action_name(SbxAction a) {
    switch (a) {
        case SBX_ACT_ALLOW:    return "allow";
        case SBX_ACT_DENY:     return "deny";
        case SBX_ACT_REDIRECT: return "redirect";
        default:               return "unknown";
    }
}

int main(int argc, char **argv) {
    const char *vec_path = (argc > 1) ? argv[1] : "vectors.txt";
    FILE *f = fopen(vec_path, "r");
    if (!f) {
        fprintf(stderr, "cannot open %s\n", vec_path);
        return 1;
    }

    const char *blocks[] = { "C:\\Secret", "C:\\Shared\\Locked" };
    const char *passes[] = { "C:\\Shared" };

    char line[1024];
    int total = 0;
    int failed = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0 || line[0] == '#') continue;

        char *net_s = strtok(line, "|");
        char *path  = strtok(NULL, "|");
        char *op_s  = strtok(NULL, "|");
        char *exp_s = strtok(NULL, "|");
        if (!net_s || !path || !op_s || !exp_s) {
            fprintf(stderr, "malformed vector line\n");
            fclose(f);
            return 1;
        }

        SbxRuleSet rules = {
            .box_root = "C:\\Boxes\\b1",
            .block_list = blocks,
            .block_count = 2,
            .passthrough_list = passes,
            .passthrough_count = 1,
            .block_network = atoi(net_s),
        };
        SbxAction got = sbx_decide(&rules, path, parse_op(op_s));
        const char *got_s = action_name(got);
        total++;
        if (strcmp(got_s, exp_s) != 0) {
            fprintf(stderr, "FAIL [%d]: net=%s op=%s path=%s expected=%s got=%s\n",
                    total, net_s, op_s, path, exp_s, got_s);
            failed++;
        }
    }

    fclose(f);
    printf("C shared vectors: %d passed, %d failed\n", total - failed, failed);
    return failed == 0 ? 0 : 1;
}
