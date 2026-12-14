#include <fltKernel.h>
#include "fortress_audit.h"

DRIVER_INITIALIZE DriverEntry;
static PFLT_FILTER Filter;
static PFLT_PORT Server;
static PFLT_PORT Client;
static EX_PUSH_LOCK RuleLock;
static EX_PUSH_LOCK ConfigurationLock;
static KSPIN_LOCK TelemetryLock;
static FORTRESS_SCOPE_ROOT Roots[FORTRESS_SCOPE_CAPACITY];
static FORTRESS_SCOPE_SET_MESSAGE StagedScopes;
static ULONG RootCount;
static BOOLEAN RootSetActive;
static ULONGLONG ScopeUntil;
static BOOLEAN ScopeAvailable;
static ULONGLONG LastGeneration;
static ULONGLONG ActiveGeneration;
static ULONGLONG Sequence;
static ULONGLONG Dropped;
static ULONGLONG Completed[FORTRESS_OPERATION_COUNT];
static FORTRESS_EVENT Ring[FORTRESS_RING_CAPACITY];

typedef struct _FORTRESS_PENDING {
    ULONGLONG Generation;
    ULONGLONG RequestorPid;
    ULONGLONG RequestorCreated100ns;
    ULONG Operation;
    ULONG Flags;
    FORTRESS_FILE_TOKEN File;
    BOOLEAN InUse;
} FORTRESS_PENDING;

typedef struct _FORTRESS_MATCH {
    ULONGLONG Generation;
    ULONG Index;
    BOOLEAN Set;
} FORTRESS_MATCH;

/* Driver-owned storage. Each slot belongs to one pre/post pair until Post
 * returns it, including FLTFL_POST_OPERATION_DRAINING. No pool allocation or
 * referenced process object crosses a callback boundary. */
static FORTRESS_PENDING Pending[FORTRESS_IN_FLIGHT_CAPACITY];
/* NT SERVICE\Fortress, as returned by sc.exe showsid Fortress.
 * The SCM adds this SID to the dedicated service token. */
static const struct {
    UCHAR Revision;
    UCHAR Count;
    SID_IDENTIFIER_AUTHORITY Authority;
    ULONG SubAuthority[6];
} FortressServiceSid = {
    SID_REVISION, 6, SECURITY_NT_AUTHORITY,
    {SECURITY_SERVICE_ID_BASE_RID, 3318791657UL, 1262190564UL, 4234053146UL, 1978626958UL, 1704359907UL}
};

static VOID ResetTelemetry(VOID)
{
    /* Caller holds RuleLock exclusively and TelemetryLock. */
    RootCount = 0;
    RootSetActive = FALSE;
    ScopeUntil = 0;
    ActiveGeneration = 0;
    Sequence = 0;
    Dropped = 0;
    RtlZeroMemory(Roots, sizeof(Roots));
    RtlZeroMemory(Completed, sizeof(Completed));
    RtlZeroMemory(Ring, sizeof(Ring));
}

static VOID ClearScope(BOOLEAN AllowNewScope)
{
    KIRQL irql;
    FltAcquirePushLockExclusive(&RuleLock);
    ScopeAvailable = AllowNewScope;
    KeAcquireSpinLock(&TelemetryLock, &irql);
    ResetTelemetry();
    KeReleaseSpinLock(&TelemetryLock, irql);
    FltReleasePushLock(&RuleLock);
}

static FORTRESS_MATCH ScopeMatches(PCUNICODE_STRING Name)
{
    FORTRESS_MATCH match = {0};
    USHORT longest = 0;
    ULONG index;
    FltAcquirePushLockShared(&RuleLock);
    if (RootCount != 0 && KeQueryInterruptTime() < ScopeUntil) {
        match.Generation = ActiveGeneration;
        match.Set = RootSetActive;
        for (index = 0; index < RootCount; ++index) {
            FORTRESS_SCOPE_ROOT *rule = &Roots[index];
            const USHORT bytes = (USHORT)(rule->PathChars * sizeof(WCHAR));
            const UNICODE_STRING root = {bytes, bytes, rule->Path};
            USHORT child;
            /* Case folding could include a distinct sibling on NTFS. */
            if (bytes <= longest || Name->Length <= bytes || Name->Buffer[rule->PathChars] != L'\\' ||
                !RtlPrefixUnicodeString(&root, Name, FALSE)) {
                continue;
            }
            longest = bytes;
            match.Index = 0;
            if (!FlagOn(rule->Flags, FORTRESS_SCOPE_RECURSIVE)) {
                for (child = rule->PathChars + 1; child < Name->Length / sizeof(WCHAR); ++child) {
                    if (Name->Buffer[child] == L'\\') {
                        break;
                    }
                }
                if (child < Name->Length / sizeof(WCHAR)) {
                    continue;
                }
            }
            match.Index = index + 1;
        }
    }
    FltReleasePushLock(&RuleLock);
    return match;
}

static BOOLEAN RuleActive(VOID)
{
    BOOLEAN active;
    FltAcquirePushLockShared(&RuleLock);
    active = RootCount != 0 && KeQueryInterruptTime() < ScopeUntil;
    FltReleasePushLock(&RuleLock);
    return active;
}

static ULONG RenameOperation(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, FORTRESS_MATCH Source,
    PULONG Flags, PULONG Destination)
{
    PFLT_FILE_NAME_INFORMATION destination = NULL;
    const ULONG offset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    const ULONG bytes = Data->Iopb->Parameters.SetFileInformation.Length;
    ULONG operation = FortressRenameSource;
    *Flags |= FORTRESS_DESTINATION_UNKNOWN;
    __try {
        PFILE_RENAME_INFORMATION rename = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        if (rename != NULL && bytes >= offset && rename->FileNameLength != 0 &&
            (rename->FileNameLength % sizeof(WCHAR)) == 0 && rename->FileNameLength <= bytes - offset &&
            NT_SUCCESS(FltGetDestinationFileNameInformation(Objects->Instance, Objects->FileObject,
                       rename->RootDirectory, rename->FileName, rename->FileNameLength,
                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &destination)) &&
            NT_SUCCESS(FltParseFileNameInformation(destination))) {
            if (destination->Stream.Length == 0) {
                const FORTRESS_MATCH target = ScopeMatches(&destination->Name);
                *Flags &= ~FORTRESS_DESTINATION_UNKNOWN;
                if (target.Generation == Source.Generation) {
                    *Destination = target.Index;
                }
                if (*Destination == 0) {
                    operation = FortressMoveOut;
                } else if (Source.Index == 0) {
                    *Flags |= FORTRESS_MOVE_IN;
                } else if (*Destination != Source.Index) {
                    *Flags |= FORTRESS_MOVE_BETWEEN_ROOTS;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        *Flags |= FORTRESS_DESTINATION_UNKNOWN;
        *Destination = 0;
        operation = FortressRenameSource;
    }
    if (destination != NULL) {
        FltReleaseFileNameInformation(destination);
    }
    return operation;
}

static FORTRESS_PENDING *Reserve(
    ULONGLONG Generation, ULONG Operation, ULONG Flags, ULONGLONG Pid, ULONGLONG Created)
{
    KIRQL irql;
    ULONG index;
    FORTRESS_PENDING *record = NULL;
    KeAcquireSpinLock(&TelemetryLock, &irql);
    if (Generation == ActiveGeneration && KeQueryInterruptTime() < ScopeUntil) {
        for (index = 0; index < FORTRESS_IN_FLIGHT_CAPACITY; ++index) {
            if (!Pending[index].InUse) {
                record = &Pending[index];
                record->Generation = Generation;
                record->Operation = Operation;
                record->Flags = Flags;
                record->RequestorPid = Pid;
                record->RequestorCreated100ns = Created;
                record->InUse = TRUE;
                break;
            }
        }
        if (record == NULL && Dropped != MAXULONGLONG) {
            ++Dropped;
        }
    }
    KeReleaseSpinLock(&TelemetryLock, irql);
    return record;
}

static VOID QueryFileToken(PCFLT_RELATED_OBJECTS Objects, FORTRESS_FILE_TOKEN *Token)
{
    static const UCHAR emptyId[16] = {0};
    FILE_ID_INFORMATION identity = {0};
    ULONG bytes = 0;
    /* The file object is borrowed only while FltMgr is processing this
     * operation. No lock or file-object reference crosses this query. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled() ||
        IoGetTopLevelIrp() != NULL || Objects->FileObject == NULL ||
        FlagOn(Objects->FileObject->Flags, FO_CLEANUP_COMPLETE)) {
        return;
    }
    if (NT_SUCCESS(FltQueryInformationFile(Objects->Instance, Objects->FileObject,
                       &identity, sizeof(identity), FileIdInformation, &bytes)) &&
        bytes >= sizeof(identity) && identity.VolumeSerialNumber != 0 &&
        RtlCompareMemory(identity.FileId.Identifier, emptyId, sizeof(emptyId)) != sizeof(emptyId)) {
        Token->VolumeSerial = identity.VolumeSerialNumber;
        RtlCopyMemory(Token->FileId, identity.FileId.Identifier, sizeof(Token->FileId));
    }
}

static FLT_PREOP_CALLBACK_STATUS Pre(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, PVOID *Context)
{
    PFLT_FILE_NAME_INFORMATION source = NULL;
    FORTRESS_PENDING *record;
    PEPROCESS requestor;
    FORTRESS_MATCH match;
    ULONGLONG pid = 0;
    ULONGLONG created = 0;
    ULONG operation;
    ULONG flags = 0;
    ULONG destination = 0;
    *Context = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        !FLT_IS_IRP_OPERATION(Data) || !RuleActive()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    switch (Data->Iopb->MajorFunction) {
    case IRP_MJ_CREATE:
        if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY | SL_OPEN_PAGING_FILE) ||
            Data->Iopb->Parameters.Create.SecurityContext == NULL ||
            !(Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess &
                 (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED))) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        operation = FortressOpenForWrite;
        break;
    case IRP_MJ_WRITE:
        operation = FortressChangeData;
        break;
    case IRP_MJ_SET_INFORMATION:
        switch (Data->Iopb->Parameters.SetFileInformation.FileInformationClass) {
        case FileEndOfFileInformation:
        case FileAllocationInformation: operation = FortressChangeSize; break;
        case FileRenameInformation:
        case FileRenameInformationEx: operation = FortressRenameSource; break;
        case FileDispositionInformation:
        case FileDispositionInformationEx: operation = FortressSetDisposition; break;
        default: return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        break;
    default: return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(Data,
                    FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &source))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!NT_SUCCESS(FltParseFileNameInformation(source)) || source->Stream.Length != 0) {
        FltReleaseFileNameInformation(source);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    match = ScopeMatches(&source->Name);
    FltReleaseFileNameInformation(source);
    if (match.Generation == 0 ||
        (match.Index == 0 && (!match.Set || operation != FortressRenameSource))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (operation == FortressRenameSource) {
        operation = RenameOperation(Data, Objects, match, &flags, &destination);
    }
    if (match.Index == 0 && destination == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (match.Set) {
        flags |= (match.Index << FORTRESS_SOURCE_SHIFT) | (destination << FORTRESS_DESTINATION_SHIFT);
    }
    /* The Filter Manager's requestor process belongs to the callback data.
     * Borrow it only in Pre and copy the numeric instance token. */
    requestor = FltGetRequestorProcess(Data);
    if (requestor != NULL) {
        const LONGLONG creation = PsGetProcessCreateTimeQuadPart(requestor);
        pid = (ULONGLONG)(ULONG_PTR)PsGetProcessId(requestor);
        if (pid != 0 && creation > 0) {
            created = (ULONGLONG)creation;
        } else {
            pid = 0;
        }
    }
    record = Reserve(match.Generation, operation, flags, pid, created);
    if (record == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (operation != FortressOpenForWrite) {
        QueryFileToken(Objects, &record->File);
    }
    *Context = record;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS Post(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, PVOID Context,
    FLT_POST_OPERATION_FLAGS Flags)
{
    KIRQL irql;
    FORTRESS_PENDING *record = Context;
    if (record == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (record->Operation == FortressOpenForWrite && !(Flags & FLTFL_POST_OPERATION_DRAINING) &&
        NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Status != STATUS_REPARSE) {
        QueryFileToken(Objects, &record->File);
    }
    KeAcquireSpinLock(&TelemetryLock, &irql);
    if (record->Generation == ActiveGeneration) {
        const ULONGLONG now = KeQueryInterruptTime();
        if ((Flags & FLTFL_POST_OPERATION_DRAINING) || now >= ScopeUntil || Sequence == MAXULONGLONG - 1) {
            if (Dropped != MAXULONGLONG) {
                ++Dropped;
            }
        } else if (NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Status != STATUS_REPARSE &&
                   !(record->Operation == FortressChangeData && Data->IoStatus.Information == 0)) {
            FORTRESS_EVENT *event = &Ring[Sequence % FORTRESS_RING_CAPACITY];
            event->Sequence = ++Sequence;
            event->CompletedAt100ns = now;
            event->RequestorPid = record->RequestorPid;
            event->RequestorCreated100ns = record->RequestorCreated100ns;
            event->Operation = record->Operation;
            event->Flags = record->Flags;
            event->File = record->File;
            if (record->Operation == FortressOpenForWrite) {
                if (Data->IoStatus.Information == FILE_CREATED) {
                    event->Flags |= FORTRESS_CREATED;
                } else if (Data->IoStatus.Information == FILE_OVERWRITTEN ||
                           Data->IoStatus.Information == FILE_SUPERSEDED) {
                    event->Flags |= FORTRESS_REPLACED;
                }
            }
            ++Completed[record->Operation];
        }
    }
    RtlZeroMemory(record, sizeof(*record));
    KeReleaseSpinLock(&TelemetryLock, irql);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS Connect(PFLT_PORT Port, PVOID Cookie, PVOID Context, ULONG Bytes, PVOID *Connection)
{
    FORTRESS_HEADER header;
    UNREFERENCED_PARAMETER(Cookie);
    if (Context == NULL || Bytes != sizeof(header)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&header, Context, sizeof(header));
    if (header.Version != FORTRESS_WIRE_VERSION || header.Command != FORTRESS_HELLO ||
        header.Bytes != Bytes) {
        return STATUS_REVISION_MISMATCH;
    }
    ClearScope(TRUE);
    Client = Port;
    *Connection = Port;
    return STATUS_SUCCESS;
}

static VOID Disconnect(PVOID Cookie)
{
    UNREFERENCED_PARAMETER(Cookie);
    ClearScope(FALSE);
    FltCloseClientPort(Filter, &Client);
}

static BOOLEAN ValidScopePath(WCHAR *Buffer, USHORT Count)
{
    const UNICODE_STRING prefix = RTL_CONSTANT_STRING(L"\\Device\\");
    UNICODE_STRING path;
    USHORT index;
    USHORT component = 8;
    BOOLEAN belowVolume = FALSE;
    if (Count <= 8 || Count >= FORTRESS_SCOPE_CHARS || Buffer[Count - 1] == L'\\') {
        return FALSE;
    }
    for (index = 0; index <= Count; ++index) {
        if (index >= 8 && (index == Count || Buffer[index] == L'\\')) {
            const USHORT length = (USHORT)(index - component);
            if (length == 0 ||
                (Buffer[component] == L'.' &&
                 (length == 1 || (length == 2 && Buffer[component + 1] == L'.')))) {
                return FALSE;
            }
            if (index != Count) {
                belowVolume = TRUE;
            }
            component = index + 1;
        }
        if (index == Count) {
            break;
        }
        if (Buffer[index] == L'\0' || Buffer[index] == L':' || Buffer[index] == L'/') {
            return FALSE;
        }
    }
    path.Length = (USHORT)(Count * sizeof(WCHAR));
    path.MaximumLength = path.Length;
    path.Buffer = Buffer;
    return belowVolume && RtlPrefixUnicodeString(&prefix, &path, TRUE);
}

static NTSTATUS PublishScopes(const FORTRESS_SCOPE_ROOT *Rules, ULONG Count, ULONG Lifetime, BOOLEAN Set)
{
    KIRQL irql;
    FltAcquirePushLockExclusive(&RuleLock);
    if (!ScopeAvailable || LastGeneration == MAXULONGLONG) {
        FltReleasePushLock(&RuleLock);
        return STATUS_INVALID_DEVICE_STATE;
    }
    KeAcquireSpinLock(&TelemetryLock, &irql);
    ResetTelemetry();
    RtlCopyMemory(Roots, Rules, Count * sizeof(Rules[0]));
    RootCount = Count;
    RootSetActive = Set;
    ScopeUntil = KeQueryInterruptTime() + (ULONGLONG)Lifetime * 10000000ULL;
    ActiveGeneration = ++LastGeneration;
    ScopeAvailable = FALSE;
    KeReleaseSpinLock(&TelemetryLock, irql);
    FltReleasePushLock(&RuleLock);
    return STATUS_SUCCESS;
}

static NTSTATUS ConfigureSingleRoot(PVOID Input)
{
    FORTRESS_SCOPE_MESSAGE message;
    FORTRESS_SCOPE_ROOT root = {0};
    RtlCopyMemory(&message, Input, sizeof(message));
    if (message.Reserved != 0 || message.LifetimeSeconds == 0 || message.LifetimeSeconds > 300 ||
        !ValidScopePath(message.Path, message.PathChars)) {
        return STATUS_INVALID_PARAMETER;
    }
    root.PathChars = message.PathChars;
    root.Flags = FORTRESS_SCOPE_RECURSIVE;
    RtlCopyMemory(root.Path, message.Path, root.PathChars * sizeof(WCHAR));
    return PublishScopes(&root, 1, message.LifetimeSeconds, FALSE);
}

static NTSTATUS ValidateScopeSet(FORTRESS_SCOPE_SET_MESSAGE *Message)
{
    ULONG index;
    if (Message->Header.Version != FORTRESS_WIRE_VERSION ||
        Message->Header.Command != FORTRESS_SCOPE_SET || Message->Header.Bytes != sizeof(*Message) ||
        Message->Count == 0 || Message->Count > FORTRESS_SCOPE_CAPACITY ||
        Message->LifetimeSeconds == 0 || Message->LifetimeSeconds > 300) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < Message->Count; ++index) {
        FORTRESS_SCOPE_ROOT *root = &Message->Roots[index];
        ULONG previous;
        if ((root->Flags & ~FORTRESS_SCOPE_RECURSIVE) != 0 ||
            !ValidScopePath(root->Path, root->PathChars)) {
            return STATUS_INVALID_PARAMETER;
        }
        for (previous = 0; previous < index; ++previous) {
            const FORTRESS_SCOPE_ROOT *prior = &Message->Roots[previous];
            const SIZE_T bytes = root->PathChars * sizeof(WCHAR);
            if (prior->PathChars == root->PathChars && RtlCompareMemory(prior->Path, root->Path, bytes) == bytes) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        RtlZeroMemory(root->Path + root->PathChars,
                      (FORTRESS_SCOPE_CHARS - root->PathChars) * sizeof(WCHAR));
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ConfigureRootSet(PVOID Input)
{
    NTSTATUS status;
    /* A single driver-owned buffer bounds concurrent configuration memory.
     * The lock order is ConfigurationLock, RuleLock, then TelemetryLock. */
    FltAcquirePushLockExclusive(&ConfigurationLock);
    __try {
        RtlCopyMemory(&StagedScopes, Input, sizeof(StagedScopes));
        status = ValidateScopeSet(&StagedScopes);
        if (NT_SUCCESS(status)) {
            status = PublishScopes(StagedScopes.Roots, StagedScopes.Count, StagedScopes.LifetimeSeconds, TRUE);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    RtlZeroMemory(&StagedScopes, sizeof(StagedScopes));
    FltReleasePushLock(&ConfigurationLock);
    return status;
}

static NTSTATUS Message(PVOID Cookie, PVOID Input, ULONG InBytes, PVOID Output,
                        ULONG OutBytes, PULONG Returned)
{
    FORTRESS_HEADER header;
    UNREFERENCED_PARAMETER(Cookie);
    *Returned = 0;
    if (Input == NULL || InBytes < sizeof(header)) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(&header, Input, sizeof(header));
        if (header.Version != FORTRESS_WIRE_VERSION || header.Bytes != InBytes) {
            return STATUS_REVISION_MISMATCH;
        }
        if (header.Command == FORTRESS_SCOPE && InBytes == sizeof(FORTRESS_SCOPE_MESSAGE) && OutBytes == 0) {
            return ConfigureSingleRoot(Input);
        }
        if (header.Command == FORTRESS_SCOPE_SET && InBytes == sizeof(FORTRESS_SCOPE_SET_MESSAGE) && OutBytes == 0) {
            return ConfigureRootSet(Input);
        }
        if (header.Command == FORTRESS_CLEAR && InBytes == sizeof(header) && OutBytes == 0) {
            ClearScope(FALSE);
            return STATUS_SUCCESS;
        }
        if (header.Command == FORTRESS_COUNTERS && InBytes == sizeof(header)) {
            FORTRESS_AUDIT_COUNTERS result = {0};
            KIRQL irql;
            if (Output == NULL || OutBytes != sizeof(result)) {
                return STATUS_INVALID_PARAMETER;
            }
            result.Version = FORTRESS_WIRE_VERSION;
            result.Bytes = sizeof(result);
            result.AuditOnly = 1;
            KeAcquireSpinLock(&TelemetryLock, &irql);
            result.ScopeValid = ActiveGeneration != 0 && KeQueryInterruptTime() < ScopeUntil;
            result.Generation = ActiveGeneration;
            result.LastSequence = Sequence;
            result.Dropped = Dropped;
            result.Evicted = Sequence > FORTRESS_RING_CAPACITY ? Sequence - FORTRESS_RING_CAPACITY : 0;
            RtlCopyMemory(result.Completed, Completed, sizeof(Completed));
            KeReleaseSpinLock(&TelemetryLock, irql);
            RtlCopyMemory(Output, &result, sizeof(result));
            *Returned = sizeof(result);
            return STATUS_SUCCESS;
        }
        if (header.Command == FORTRESS_READ && InBytes == sizeof(FORTRESS_READ_MESSAGE)) {
            FORTRESS_READ_MESSAGE request;
            FORTRESS_BATCH result = {0};
            ULONGLONG next;
            KIRQL irql;
            if (Output == NULL || OutBytes != sizeof(result)) {
                return STATUS_INVALID_PARAMETER;
            }
            RtlCopyMemory(&request, Input, sizeof(request));
            if (request.Reserved != 0 || request.Generation == 0) {
                return STATUS_INVALID_PARAMETER;
            }
            result.Version = FORTRESS_WIRE_VERSION;
            result.Bytes = sizeof(result);
            KeAcquireSpinLock(&TelemetryLock, &irql);
            if (request.Generation != ActiveGeneration || KeQueryInterruptTime() >= ScopeUntil ||
                request.AfterSequence > Sequence) {
                KeReleaseSpinLock(&TelemetryLock, irql);
                return STATUS_INVALID_DEVICE_STATE;
            }
            result.Generation = ActiveGeneration;
            result.LastSequence = Sequence;
            result.FirstAvailable = Sequence > FORTRESS_RING_CAPACITY
                ? Sequence - FORTRESS_RING_CAPACITY + 1 : 1;
            next = request.AfterSequence + 1;
            if (next < result.FirstAvailable) {
                next = result.FirstAvailable;
            }
            while (next <= Sequence && result.Count < FORTRESS_BATCH_CAPACITY) {
                result.Events[result.Count++] = Ring[(next - 1) % FORTRESS_RING_CAPACITY];
                ++next;
            }
            KeReleaseSpinLock(&TelemetryLock, irql);
            RtlCopyMemory(Output, &result, sizeof(result));
            *Returned = sizeof(result);
            return STATUS_SUCCESS;
        }
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS InstanceSetup(PCFLT_RELATED_OBJECTS Objects, FLT_INSTANCE_SETUP_FLAGS Flags,
                              DEVICE_TYPE Type, FLT_FILESYSTEM_TYPE Filesystem)
{
    UNREFERENCED_PARAMETER(Objects);
    UNREFERENCED_PARAMETER(Flags);
    return Type == FILE_DEVICE_DISK_FILE_SYSTEM && Filesystem == FLT_FSTYPE_NTFS
        ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

static NTSTATUS Unload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    FltCloseCommunicationPort(Server);
    ClearScope(FALSE);
    FltCloseClientPort(Filter, &Client);
    FltUnregisterFilter(Filter);
    FltDeletePushLock(&ConfigurationLock);
    FltDeletePushLock(&RuleLock);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION Operations[] = {
    {IRP_MJ_CREATE, 0, Pre, Post, NULL},
    {IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, Pre, Post, NULL},
    {IRP_MJ_SET_INFORMATION, 0, Pre, Post, NULL},
    {IRP_MJ_OPERATION_END}
};

static const FLT_REGISTRATION Registration = {
    .Size = sizeof(FLT_REGISTRATION),
    .Version = FLT_REGISTRATION_VERSION,
    .OperationRegistration = Operations,
    .FilterUnloadCallback = Unload,
    .InstanceSetupCallback = InstanceSetup,
};

NTSTATUS DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    SECURITY_DESCRIPTOR descriptor;
    DECLSPEC_ALIGN(4) UCHAR storage[sizeof(ACL) + 2 * (sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE)];
    PACL acl = (PACL)storage;
    UNICODE_STRING name = RTL_CONSTANT_STRING(FORTRESS_PORT_NAME);
    OBJECT_ATTRIBUTES attributes;
    UNREFERENCED_PARAMETER(RegistryPath);
    FltInitializePushLock(&ConfigurationLock);
    FltInitializePushLock(&RuleLock);
    KeInitializeSpinLock(&TelemetryLock);
    status = FltRegisterFilter(Driver, &Registration, &Filter);
    if (!NT_SUCCESS(status)) {
        FltDeletePushLock(&ConfigurationLock);
        FltDeletePushLock(&RuleLock);
        return status;
    }
    status = RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlCreateAcl(acl, sizeof(storage), ACL_REVISION);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_ALL_ACCESS, SeExports->SeLocalSystemSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_ALL_ACCESS, (PSID)&FortressServiceSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetDaclSecurityDescriptor(&descriptor, TRUE, acl, FALSE);
    }
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                                   NULL, &descriptor);
        status = FltCreateCommunicationPort(Filter, &Server, &attributes, NULL,
                                            Connect, Disconnect, Message, 1);
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(Filter);
        if (!NT_SUCCESS(status)) {
            FltCloseCommunicationPort(Server);
            ClearScope(FALSE);
            FltCloseClientPort(Filter, &Client);
        }
    }
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(Filter);
        FltDeletePushLock(&ConfigurationLock);
        FltDeletePushLock(&RuleLock);
    }
    return status;
}
