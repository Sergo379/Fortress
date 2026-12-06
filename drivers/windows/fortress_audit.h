#ifndef FORTRESS_AUDIT_H
#define FORTRESS_AUDIT_H

#define FORTRESS_PORT_NAME L"\\FortressAuditV1"
#define FORTRESS_WIRE_VERSION 1UL
#define FORTRESS_SCOPE_CHARS 512
#define FORTRESS_HELLO 1UL
#define FORTRESS_SCOPE 2UL
#define FORTRESS_COUNTERS 3UL
#define FORTRESS_CLEAR 4UL
#define FORTRESS_OPERATION_COUNT 6

typedef struct _FORTRESS_HEADER {
    ULONG Version;
    ULONG Command;
    ULONG Bytes;
} FORTRESS_HEADER;

typedef struct _FORTRESS_SCOPE_MESSAGE {
    FORTRESS_HEADER Header;
    ULONG LifetimeSeconds;
    USHORT PathChars;
    WCHAR Path[FORTRESS_SCOPE_CHARS];
} FORTRESS_SCOPE_MESSAGE;

typedef struct _FORTRESS_AUDIT_COUNTERS {
    ULONG Version;
    ULONG Bytes;
    ULONG ScopeValid;
    ULONG AuditOnly;
    ULONGLONG Completed[FORTRESS_OPERATION_COUNT];
} FORTRESS_AUDIT_COUNTERS;

enum {
    FortressOpenForWrite,
    FortressChangeData,
    FortressChangeSize,
    FortressRenameSource,
    FortressSetDisposition,
    FortressMoveOut
};

#endif
