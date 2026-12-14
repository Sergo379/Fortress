#ifndef FORTRESS_AUDIT_H
#define FORTRESS_AUDIT_H

#define FORTRESS_PORT_NAME L"\\FortressAuditV3"
#define FORTRESS_WIRE_VERSION 3UL
#define FORTRESS_SCOPE_CHARS 512
#define FORTRESS_HELLO 1UL
#define FORTRESS_SCOPE 2UL
#define FORTRESS_COUNTERS 3UL
#define FORTRESS_CLEAR 4UL
#define FORTRESS_READ 5UL
#define FORTRESS_SCOPE_SET 6UL
#define FORTRESS_OPERATION_COUNT 6
#define FORTRESS_RING_CAPACITY 128
#define FORTRESS_BATCH_CAPACITY 16
#define FORTRESS_IN_FLIGHT_CAPACITY 64
#define FORTRESS_SCOPE_CAPACITY 16
#define FORTRESS_SCOPE_RECURSIVE 1

#define FORTRESS_DESTINATION_UNKNOWN 1UL
#define FORTRESS_CREATED 2UL
#define FORTRESS_REPLACED 4UL
#define FORTRESS_MOVE_IN 8UL
#define FORTRESS_MOVE_BETWEEN_ROOTS 16UL
#define FORTRESS_SOURCE_SHIFT 8
#define FORTRESS_DESTINATION_SHIFT 16
#define FORTRESS_ROOT_MASK 0xffUL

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
    USHORT Reserved;
} FORTRESS_SCOPE_MESSAGE;

typedef struct _FORTRESS_SCOPE_ROOT {
    USHORT PathChars;
    USHORT Flags;
    WCHAR Path[FORTRESS_SCOPE_CHARS];
} FORTRESS_SCOPE_ROOT;

typedef struct _FORTRESS_SCOPE_SET_MESSAGE {
    FORTRESS_HEADER Header;
    ULONG LifetimeSeconds;
    ULONG Count;
    FORTRESS_SCOPE_ROOT Roots[FORTRESS_SCOPE_CAPACITY];
} FORTRESS_SCOPE_SET_MESSAGE;

typedef struct _FORTRESS_AUDIT_COUNTERS {
    ULONG Version;
    ULONG Bytes;
    ULONG ScopeValid;
    ULONG AuditOnly;
    ULONGLONG Generation;
    ULONGLONG LastSequence;
    ULONGLONG Dropped;
    ULONGLONG Evicted;
    ULONGLONG Completed[FORTRESS_OPERATION_COUNT];
} FORTRESS_AUDIT_COUNTERS;

typedef struct _FORTRESS_READ_MESSAGE {
    FORTRESS_HEADER Header;
    ULONG Reserved;
    ULONGLONG Generation;
    ULONGLONG AfterSequence;
} FORTRESS_READ_MESSAGE;

typedef struct _FORTRESS_FILE_TOKEN {
    ULONGLONG VolumeSerial;
    UCHAR FileId[16];
} FORTRESS_FILE_TOKEN;

typedef struct _FORTRESS_EVENT {
    ULONGLONG Sequence;
    ULONGLONG CompletedAt100ns;
    ULONGLONG RequestorPid;
    ULONGLONG RequestorCreated100ns;
    ULONG Operation;
    ULONG Flags;
    FORTRESS_FILE_TOKEN File;
} FORTRESS_EVENT;

typedef struct _FORTRESS_BATCH {
    ULONG Version;
    ULONG Bytes;
    ULONG Count;
    ULONG Reserved;
    ULONGLONG Generation;
    ULONGLONG FirstAvailable;
    ULONGLONG LastSequence;
    FORTRESS_EVENT Events[FORTRESS_BATCH_CAPACITY];
} FORTRESS_BATCH;

enum {
    FortressOpenForWrite,
    FortressChangeData,
    FortressChangeSize,
    FortressRenameSource,
    FortressSetDisposition,
    FortressMoveOut
};

#endif
