#include <fltKernel.h>
#include "fortress_audit.h"

DRIVER_INITIALIZE DriverEntry;
static PFLT_FILTER Filter;
static PFLT_PORT Server;
static PFLT_PORT Client;
static EX_PUSH_LOCK RuleLock;
static WCHAR Scope[FORTRESS_SCOPE_CHARS];
static USHORT ScopeBytes;
static ULONGLONG ScopeUntil;
static DECLSPEC_ALIGN(8) volatile LONG64 Completed[FORTRESS_OPERATION_COUNT];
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

static VOID ClearScope(VOID)
{
    FltAcquirePushLockExclusive(&RuleLock);
    ScopeBytes = 0;
    ScopeUntil = 0;
    FltReleasePushLock(&RuleLock);
}

static BOOLEAN ScopeMatches(PUNICODE_STRING Name)
{
    BOOLEAN match = FALSE;
    FltAcquirePushLockShared(&RuleLock);
    if (ScopeBytes != 0 && KeQueryInterruptTime() < ScopeUntil &&
        Name->Length > ScopeBytes && Name->Buffer[ScopeBytes / sizeof(WCHAR)] == L'\\') {
        UNICODE_STRING root = {ScopeBytes, ScopeBytes, Scope};
        match = RtlPrefixUnicodeString(&root, Name, TRUE);
    }
    FltReleasePushLock(&RuleLock);
    return match;
}

static BOOLEAN RuleActive(VOID)
{
    BOOLEAN active;
    FltAcquirePushLockShared(&RuleLock);
    active = ScopeBytes != 0 && KeQueryInterruptTime() < ScopeUntil;
    FltReleasePushLock(&RuleLock);
    return active;
}

static FLT_PREOP_CALLBACK_STATUS Pre(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, PVOID *Context)
{
    PFLT_FILE_NAME_INFORMATION source = NULL;
    ULONG operation;
    *Context = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        FltGetRequestorProcessId(Data) == 0 || !FLT_IS_IRP_OPERATION(Data) || !RuleActive()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    switch (Data->Iopb->MajorFunction) {
    case IRP_MJ_CREATE:
        if (Data->Iopb->Parameters.Create.SecurityContext == NULL ||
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
    if (!NT_SUCCESS(FltParseFileNameInformation(source)) ||
        source->Stream.Length != 0 || !ScopeMatches(&source->Name)) {
        FltReleaseFileNameInformation(source);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    FltReleaseFileNameInformation(source);
    if (operation == FortressRenameSource) {
        PFILE_RENAME_INFORMATION rename = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        const ULONG offset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
        const ULONG bytes = Data->Iopb->Parameters.SetFileInformation.Length;
        PFLT_FILE_NAME_INFORMATION destination = NULL;
        if (rename != NULL && bytes >= offset && rename->FileNameLength <= bytes - offset &&
            NT_SUCCESS(FltGetDestinationFileNameInformation(Objects->Instance, Objects->FileObject,
                       rename->RootDirectory, rename->FileName, rename->FileNameLength,
                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &destination))) {
            if (!ScopeMatches(&destination->Name)) {
                operation = FortressMoveOut;
            }
            FltReleaseFileNameInformation(destination);
        }
    }
    *Context = ULongToPtr(operation + 1);
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS Post(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects, PVOID Context,
    FLT_POST_OPERATION_FLAGS Flags)
{
    ULONG operation = PtrToUlong(Context) - 1;
    UNREFERENCED_PARAMETER(Objects);
    if (!(Flags & FLTFL_POST_OPERATION_DRAINING) && NT_SUCCESS(Data->IoStatus.Status) &&
        Data->IoStatus.Status != STATUS_REPARSE && operation < FORTRESS_OPERATION_COUNT) {
        InterlockedIncrement64(&Completed[operation]);
    }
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
    ClearScope();
    Client = Port;
    *Connection = Port;
    return STATUS_SUCCESS;
}

static VOID Disconnect(PVOID Cookie)
{
    UNREFERENCED_PARAMETER(Cookie);
    FltCloseClientPort(Filter, &Client);
    ClearScope();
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
        if (header.Command == FORTRESS_SCOPE && InBytes == sizeof(FORTRESS_SCOPE_MESSAGE)) {
            FORTRESS_SCOPE_MESSAGE message;
            UNICODE_STRING devicePrefix = RTL_CONSTANT_STRING(L"\\Device\\");
            UNICODE_STRING path;
            USHORT index;
            USHORT component = 8;
            BOOLEAN belowVolume = FALSE;
            RtlCopyMemory(&message, Input, sizeof(message));
            if (message.PathChars <= 8 || message.PathChars >= FORTRESS_SCOPE_CHARS ||
                message.LifetimeSeconds == 0 || message.LifetimeSeconds > 300 ||
                message.Path[message.PathChars - 1] == L'\\') {
                return STATUS_INVALID_PARAMETER;
            }
            for (index = 0; index <= message.PathChars; ++index) {
                if (index >= 8 && (index == message.PathChars || message.Path[index] == L'\\')) {
                    USHORT length = index - component;
                    if (length == 0 ||
                        (message.Path[component] == L'.' &&
                         (length == 1 || (length == 2 && message.Path[component + 1] == L'.')))) {
                        return STATUS_INVALID_PARAMETER;
                    }
                    if (index != message.PathChars) {
                        belowVolume = TRUE;
                    }
                    component = index + 1;
                }
                if (index == message.PathChars) {
                    break;
                }
                if (message.Path[index] == L'\0' || message.Path[index] == L':' ||
                    message.Path[index] == L'/') {
                    return STATUS_INVALID_PARAMETER;
                }
            }
            path.Length = message.PathChars * sizeof(WCHAR);
            path.MaximumLength = path.Length;
            path.Buffer = message.Path;
            if (!belowVolume || !RtlPrefixUnicodeString(&devicePrefix, &path, TRUE)) {
                return STATUS_INVALID_PARAMETER;
            }
            FltAcquirePushLockExclusive(&RuleLock);
            RtlCopyMemory(Scope, path.Buffer, path.Length);
            ScopeBytes = path.Length;
            ScopeUntil = KeQueryInterruptTime() + (ULONGLONG)message.LifetimeSeconds * 10000000ULL;
            FltReleasePushLock(&RuleLock);
            return STATUS_SUCCESS;
        }
        if (header.Command == FORTRESS_CLEAR && InBytes == sizeof(header)) {
            ClearScope();
            return STATUS_SUCCESS;
        }
        if (header.Command == FORTRESS_COUNTERS && InBytes == sizeof(header)) {
            FORTRESS_AUDIT_COUNTERS result = {0};
            ULONG index;
            if (Output == NULL || OutBytes != sizeof(result)) {
                return STATUS_INVALID_PARAMETER;
            }
            result.Version = FORTRESS_WIRE_VERSION;
            result.Bytes = sizeof(result);
            result.ScopeValid = RuleActive();
            result.AuditOnly = 1;
            for (index = 0; index < FORTRESS_OPERATION_COUNT; ++index) {
                result.Completed[index] = InterlockedCompareExchange64(&Completed[index], 0, 0);
            }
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
    FltCloseClientPort(Filter, &Client);
    ClearScope();
    FltUnregisterFilter(Filter);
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
    FltInitializePushLock(&RuleLock);
    status = FltRegisterFilter(Driver, &Registration, &Filter);
    if (!NT_SUCCESS(status)) {
        FltDeletePushLock(&RuleLock);
        return status;
    }
    status = RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlCreateAcl(acl, sizeof(storage), ACL_REVISION);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_CONNECT, SeExports->SeLocalSystemSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_CONNECT, (PSID)&FortressServiceSid);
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
            FltCloseClientPort(Filter, &Client);
        }
    }
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(Filter);
        FltDeletePushLock(&RuleLock);
    }
    return status;
}
