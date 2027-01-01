/* M4.3: Portable policy decision engine (compiles in both user mode and WDK). */
#ifndef SBX_POLICY_CORE_H
#define SBX_POLICY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum SbxOp {
    SBX_OP_READ    = 1,
    SBX_OP_WRITE   = 2,
    SBX_OP_DELETE  = 3,
    SBX_OP_SETINFO = 4
} SbxOp;

typedef enum SbxAction {
    SBX_ACT_ALLOW    = 1,
    SBX_ACT_DENY     = 2,
    SBX_ACT_REDIRECT = 3
} SbxAction;

typedef struct SbxRuleSet {
    const char *box_root;              /* e.g. "C:\\Boxes\\b1" */
    const char *const *block_list;     /* directory/file prefixes (always beat passthrough) */
    size_t block_count;
    const char *const *passthrough_list;
    size_t passthrough_count;
    int block_network;                 /* non-zero to deny network paths */
} SbxRuleSet;

/* Pure decision function. Fail-closed: returns SBX_ACT_DENY on invalid inputs. */
SbxAction sbx_decide(const SbxRuleSet *rules, const char *path, SbxOp op);

#ifdef __cplusplus
}
#endif

#endif /* SBX_POLICY_CORE_H */
